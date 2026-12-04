//! Backend for Linux / macOS / BSD.
//!
//! Replies are read from a raw ICMP socket. In ICMP mode the same socket
//! sends echo requests, in UDP mode probes go through a normal UDP socket.

use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::thread;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use super::privs;
use crate::cli::{Config, Method, Wait};
use crate::error::{Error, Result};
use crate::packet::{self, Parsed, ProbeKey, ReplyKind};
use crate::probe::{PacketSize, Probe, Prober, Reply};

// enough for any icmp error message
const RECV_BUF_LEN: usize = 2048;
// ENOBUFS when sending faster than the interface: retry this many times
const SEND_ATTEMPTS: u32 = 8;

#[derive(Debug)]
pub struct UnixProber {
    target: IpAddr,
    target_addr: SockAddr,
    method: Method,
    // raw socket, receives replies (and sends in icmp mode)
    icmp: Socket,
    // udp socket + its local port, only in udp mode
    udp: Option<(Socket, u16)>,
    ident: u16,
    base_port: u16,
    payload: Vec<u8>,
    wait: Wait,
    send_wait: Duration,
    dont_fragment: bool,
    // ttl set on the sending socket now. probes of one hop go in a row,
    // so most setsockopt calls can be skipped
    ttl: Option<u8>,
    send_buf: Vec<u8>,
    recv_buf: Box<[MaybeUninit<u8>]>,
}

impl UnixProber {
    pub fn new(cfg: &Config, target: IpAddr, size: PacketSize) -> Result<Self> {
        let ipv6 = target.is_ipv6();
        let (domain, proto) = if ipv6 {
            (Domain::IPV6, Protocol::ICMPV6)
        } else {
            (Domain::IPV4, Protocol::ICMPV4)
        };

        let icmp = Socket::new(domain, Type::RAW, Some(proto)).map_err(|e| {
            if matches!(e.kind(), io::ErrorKind::PermissionDenied)
                || e.raw_os_error() == Some(libc::EPERM)
            {
                Error::Permission(e)
            } else {
                Error::io("cannot create raw ICMP socket")(e)
            }
        })?;
        if let Some(src) = cfg.source {
            icmp.bind(&SocketAddr::new(src, 0).into())
                .map_err(Error::io("cannot bind to source address"))?;
        }

        let udp = match cfg.method {
            Method::Icmp => None,
            Method::Udp => {
                let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
                    .map_err(Error::io("cannot create UDP socket"))?;
                let unspecified: IpAddr = if ipv6 {
                    Ipv6Addr::UNSPECIFIED.into()
                } else {
                    Ipv4Addr::UNSPECIFIED.into()
                };
                let local = SocketAddr::new(cfg.source.unwrap_or(unspecified), 0);
                sock.bind(&local.into())
                    .map_err(Error::io("cannot bind UDP socket"))?;
                let port = sock
                    .local_addr()
                    .ok()
                    .and_then(|a| a.as_socket())
                    .map(|a| a.port())
                    .ok_or(Error::Unsupported("cannot determine local UDP port"))?;
                Some((sock, port))
            }
        };

        let sender = udp.as_ref().map_or(&icmp, |(s, _)| s);
        set_fragmentation(sender, ipv6, cfg.dont_fragment)?;

        // sockets are open, root is not needed anymore
        privs::drop_root()?;

        Ok(Self {
            target,
            target_addr: SocketAddr::new(target, 0).into(),
            method: cfg.method,
            icmp,
            udp,
            // icmp id is only 16 bits
            ident: std::process::id() as u16,
            base_port: cfg.port,
            payload: packet::make_payload(size.payload),
            wait: cfg.wait,
            send_wait: cfg.send_wait,
            dont_fragment: cfg.dont_fragment,
            ttl: None,
            send_buf: Vec::with_capacity(packet::ICMP_HEADER_LEN + size.payload),
            recv_buf: vec![MaybeUninit::uninit(); RECV_BUF_LEN].into_boxed_slice(),
        })
    }

    fn send_probe(&mut self, probe: Probe) -> Result<()> {
        let ipv6 = self.target.is_ipv6();
        let sock = match &self.udp {
            Some((s, _)) => s,
            None => &self.icmp,
        };
        if self.ttl != Some(probe.ttl) {
            set_ttl(sock, ipv6, probe.ttl)?;
            self.ttl = Some(probe.ttl);
        }
        if self.udp.is_some() {
            // cli checks that base + index fits in u16
            let port = self.base_port + probe.index;
            let dst: SockAddr = SocketAddr::new(self.target, port).into();
            send(sock, &self.payload, &dst, self.dont_fragment)
        } else {
            packet::build_echo_request(
                &mut self.send_buf,
                ipv6,
                self.ident,
                probe.index,
                &self.payload,
            );
            send(sock, &self.send_buf, &self.target_addr, self.dont_fragment)
        }
    }

    /// Returns index of our probe this message answers, or None if it's not ours.
    fn probe_index(&self, parsed: &Parsed) -> Option<u16> {
        if parsed.probe_dst.is_some_and(|dst| dst != self.target) {
            return None;
        }
        match (parsed.key, &self.udp, self.method) {
            (ProbeKey::Echo { ident, seq }, None, Method::Icmp) if ident == self.ident => Some(seq),
            (ProbeKey::Udp { src_port, dst_port }, Some((_, local)), Method::Udp)
                if src_port == *local =>
            {
                Some(dst_port.wrapping_sub(self.base_port))
            }
            _ => None,
        }
    }

    /// Reads replies until all probes are answered or time is up.
    /// `until` is a fixed deadline; None means the adaptive one from `-w`.
    fn receive(&mut self, pending: &mut Pending<'_>, until: Option<Instant>) -> Result<()> {
        let mut deadline = until.or_else(|| pending.deadline(&self.wait));
        while pending.outstanding > 0 {
            let Some(timeout) = deadline
                .and_then(|d| d.checked_duration_since(Instant::now()))
                .filter(|d| !d.is_zero())
            else {
                return Ok(());
            };
            self.icmp
                .set_read_timeout(Some(timeout))
                .map_err(Error::io("cannot set socket timeout"))?;

            let (len, from) = match self.icmp.recv_from(&mut self.recv_buf) {
                Ok(r) => r,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::io("receive failed")(e)),
            };
            let received_at = Instant::now();
            let Some(from) = from.as_socket().map(|a| a.ip()) else {
                continue;
            };

            // SAFETY: recv_from filled first `len` bytes
            let data = unsafe { assume_init(&self.recv_buf[..len]) };
            let parsed = if self.target.is_ipv6() {
                packet::parse_icmpv6(data)
            } else {
                packet::parse_icmpv4(data)
            };
            let Some(parsed) = parsed else { continue };
            // echo reply should come only from target
            if parsed.probe_dst.is_none() && from != self.target {
                continue;
            }
            let Some(index) = self.probe_index(&parsed) else {
                continue;
            };
            // a new rtt may bring the adaptive deadline closer
            if pending.record(index, from, received_at, parsed.kind) && until.is_none() {
                deadline = pending.deadline(&self.wait);
            }
        }
        Ok(())
    }
}

impl Prober for UnixProber {
    fn run_batch(&mut self, probes: &[Probe]) -> Result<Vec<Option<Reply>>> {
        let mut pending = Pending::new(probes);
        for (slot, &probe) in probes.iter().enumerate() {
            self.send_probe(probe)?;
            // after the send: a retry on ENOBUFS shouldn't count as rtt
            let sent = Instant::now();
            pending.sent_at[slot] = Some(sent);
            // with -z we wait between probes, read replies meanwhile
            // so rtt is not wrong
            if !self.send_wait.is_zero() && slot + 1 < probes.len() {
                self.receive(&mut pending, Some(sent + self.send_wait))?;
            }
        }
        self.receive(&mut pending, None)?;
        Ok(pending.replies)
    }
}

/// State of probes sent in one batch.
struct Pending<'a> {
    probes: &'a [Probe],
    // probe indexes in a batch go in a row (see trace.rs), so the slot of a
    // reply is just index - base
    base: u16,
    sent_at: Vec<Option<Instant>>,
    replies: Vec<Option<Reply>>,
    outstanding: usize,
    // slowest reply per hop, by ttl - first ttl of the batch
    first_ttl: u8,
    hop_rtt: Vec<Option<Duration>>,
}

impl<'a> Pending<'a> {
    fn new(probes: &'a [Probe]) -> Self {
        let base = probes.first().map_or(0, |p| p.index);
        debug_assert!(
            probes
                .iter()
                .enumerate()
                .all(|(i, p)| usize::from(p.index.wrapping_sub(base)) == i)
        );
        let first_ttl = probes.first().map_or(0, |p| p.ttl);
        let last_ttl = probes.last().map_or(0, |p| p.ttl);
        Self {
            probes,
            base,
            sent_at: vec![None; probes.len()],
            replies: vec![None; probes.len()],
            outstanding: probes.len(),
            first_ttl,
            hop_rtt: vec![None; usize::from(last_ttl - first_ttl) + 1],
        }
    }

    fn hop_rtt(&self, ttl: u8) -> Option<Duration> {
        self.hop_rtt[usize::from(ttl - self.first_ttl)]
    }

    /// Saves the reply. false if it's a duplicate or not from this batch.
    fn record(&mut self, index: u16, from: IpAddr, at: Instant, kind: ReplyKind) -> bool {
        let slot = usize::from(index.wrapping_sub(self.base));
        if slot >= self.probes.len() || self.replies[slot].is_some() {
            return false;
        }
        let Some(sent) = self.sent_at[slot] else {
            return false;
        };
        let rtt = at.saturating_duration_since(sent);
        self.replies[slot] = Some(Reply { from, rtt, kind });
        self.outstanding -= 1;
        let hop = &mut self.hop_rtt[usize::from(self.probes[slot].ttl - self.first_ttl)];
        *hop = (*hop).max(Some(rtt));
        true
    }

    /// When to stop waiting for the rest. Each probe waits at most `max`, but
    /// once its own hop answered other probes, HERE x that rtt is enough, and
    /// once a later hop answered, NEAR x its rtt: a silent router won't
    /// suddenly answer after the ones behind it did.
    fn deadline(&self, wait: &Wait) -> Option<Instant> {
        // slowest reply from the hops after the current one; slots go by
        // ttl, so walking from the end collects them as we go
        let mut later: Option<Duration> = None;
        let mut hop: Option<u8> = None;
        let mut latest = None;
        for (slot, p) in self.probes.iter().enumerate().rev() {
            if hop != Some(p.ttl) {
                if let Some(done) = hop {
                    later = later.max(self.hop_rtt(done));
                }
                hop = Some(p.ttl);
            }
            if self.replies[slot].is_some() {
                continue;
            }
            let Some(sent) = self.sent_at[slot] else {
                continue;
            };
            let mut limit = wait.max;
            if let Some(rtt) = self.hop_rtt(p.ttl).filter(|_| wait.here > 0.0) {
                limit = limit.min(rtt.mul_f64(wait.here));
            }
            if let Some(rtt) = later.filter(|_| wait.near > 0.0) {
                limit = limit.min(rtt.mul_f64(wait.near));
            }
            latest = latest.max(Some(sent + limit));
        }
        latest
    }
}

fn set_ttl(sock: &Socket, ipv6: bool, ttl: u8) -> Result<()> {
    let r = if ipv6 {
        sock.set_unicast_hops_v6(u32::from(ttl))
    } else {
        sock.set_ttl_v4(u32::from(ttl))
    };
    r.map_err(Error::io("cannot set TTL"))
}

// Linux sets DF on everything by default (path MTU discovery) and then
// refuses to send more than the MTU it knows. Like traceroute, turn that off
// unless -F; with -F set DF but ignore the cached MTU, so every hop gets asked.
#[cfg(target_os = "linux")]
fn set_fragmentation(sock: &Socket, ipv6: bool, dont_fragment: bool) -> Result<()> {
    let (level, name, value) = match (ipv6, dont_fragment) {
        (false, false) => (
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_DONT,
        ),
        (false, true) => (
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_PROBE,
        ),
        (true, false) => (
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_DONT,
        ),
        (true, true) => (
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_PROBE,
        ),
    };
    setsockopt_int(sock, level, name, value)
}

// the BSDs fragment by default, DF only on request
#[cfg(not(target_os = "linux"))]
fn set_fragmentation(sock: &Socket, ipv6: bool, dont_fragment: bool) -> Result<()> {
    match (dont_fragment, ipv6) {
        (false, _) => Ok(()),
        (true, true) => setsockopt_int(sock, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 1),
        (true, false) => ipv4_dont_fragment(sock),
    }
}

#[cfg(target_vendor = "apple")]
fn ipv4_dont_fragment(sock: &Socket) -> Result<()> {
    setsockopt_int(sock, libc::IPPROTO_IP, libc::IP_DONTFRAG, 1)
}

// libc has no IP_DONTFRAG for the other BSDs
#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn ipv4_dont_fragment(_: &Socket) -> Result<()> {
    Err(Error::Unsupported(
        "-F over IPv4 is not supported on this system",
    ))
}

fn setsockopt_int(
    sock: &Socket,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> Result<()> {
    // SAFETY: valid fd, the value is a c_int and its size is passed along
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            name,
            (&raw const value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(Error::io("cannot set fragmentation option")(
            io::Error::last_os_error(),
        ))
    }
}

fn send(sock: &Socket, buf: &[u8], to: &SockAddr, dont_fragment: bool) -> Result<()> {
    let mut attempts = 0;
    loop {
        match sock.send_to(buf, to) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            // interface queue is full (macOS does this on bursts), give it a moment
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) && attempts < SEND_ATTEMPTS => {
                attempts += 1;
                thread::sleep(Duration::from_millis(1 << attempts));
            }
            Err(e) if dont_fragment && e.raw_os_error() == Some(libc::EMSGSIZE) => {
                return Err(Error::io(
                    "probe is bigger than the interface MTU and -F forbids fragmenting it, \
                     use a smaller packet_len",
                )(e));
            }
            Err(e) => return Err(Error::io("send failed")(e)),
        }
    }
}

/// # Safety
/// All bytes in `buf` must be initialized.
unsafe fn assume_init(buf: &[MaybeUninit<u8>]) -> &[u8] {
    // SAFETY: MaybeUninit<u8> has same layout as u8
    unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

    // 3 hops x 2 queries, ttl 5..=7, indexes 10..=15
    fn batch() -> Vec<Probe> {
        (0..6)
            .map(|i| Probe {
                index: 10 + i,
                ttl: 5 + (i / 2) as u8,
            })
            .collect()
    }

    fn wait() -> Wait {
        Wait {
            max: Duration::from_secs(5),
            here: 3.0,
            near: 10.0,
        }
    }

    fn sent_all(p: &mut Pending<'_>, at: Instant) {
        p.sent_at.iter_mut().for_each(|s| *s = Some(at));
    }

    #[test]
    fn nothing_heard_waits_max() {
        let probes = batch();
        let mut p = Pending::new(&probes);
        let t0 = Instant::now();
        sent_all(&mut p, t0);
        assert_eq!(p.deadline(&wait()), Some(t0 + Duration::from_secs(5)));
    }

    #[test]
    fn later_hop_answer_cuts_the_wait() {
        let probes = batch();
        let mut p = Pending::new(&probes);
        let t0 = Instant::now();
        sent_all(&mut p, t0);
        // ttl 7 answered both probes in 20 ms, ttl 5 and 6 are silent
        let at = t0 + Duration::from_millis(20);
        let kind = ReplyKind::TimeExceeded;
        assert!(p.record(14, ROUTER, at, kind));
        assert!(p.record(15, ROUTER, at, kind));
        // NEAR = 10 x 20 ms
        assert_eq!(p.deadline(&wait()), Some(t0 + Duration::from_millis(200)));
        // without NEAR it's back to MAX
        let no_near = Wait {
            near: 0.0,
            ..wait()
        };
        assert_eq!(p.deadline(&no_near), Some(t0 + Duration::from_secs(5)));
    }

    #[test]
    fn same_hop_answer_cuts_the_wait() {
        let probes: Vec<Probe> = batch().into_iter().take(2).collect();
        let mut p = Pending::new(&probes);
        let t0 = Instant::now();
        sent_all(&mut p, t0);
        let at = t0 + Duration::from_millis(30);
        assert!(p.record(10, ROUTER, at, ReplyKind::TimeExceeded));
        // HERE = 3 x 30 ms for the other probe of the hop
        assert_eq!(p.deadline(&wait()), Some(t0 + Duration::from_millis(90)));
    }

    #[test]
    fn replies_from_other_batches_and_duplicates_are_dropped() {
        let probes = batch();
        let mut p = Pending::new(&probes);
        sent_all(&mut p, Instant::now());
        let now = Instant::now();
        let kind = ReplyKind::TimeExceeded;
        assert!(!p.record(9, ROUTER, now, kind));
        assert!(!p.record(16, ROUTER, now, kind));
        assert!(p.record(12, ROUTER, now, kind));
        assert!(!p.record(12, ROUTER, now, kind));
        assert_eq!(p.outstanding, 5);
        // all answered: nothing left to wait for
        for i in [10, 11, 13, 14, 15] {
            p.record(i, ROUTER, now, kind);
        }
        assert_eq!(p.deadline(&wait()), None);
    }
}
