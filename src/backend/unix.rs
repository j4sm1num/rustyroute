//! Backend for Linux / macOS / BSD.
//!
//! Replies are read from a raw ICMP socket. In ICMP mode the same socket
//! sends echo requests, in UDP mode probes go through a normal UDP socket.
//! TTL is set before every send.

use std::collections::HashMap;
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::cli::{Config, Method};
use crate::error::{Error, Result};
use crate::packet::{self, Parsed, ProbeKey};
use crate::probe::{PacketSize, Probe, Prober, Reply};

// enough for any icmp error message
const RECV_BUF_LEN: usize = 2048;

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
    wait: Duration,
    send_wait: Duration,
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
                    std::net::Ipv6Addr::UNSPECIFIED.into()
                } else {
                    std::net::Ipv4Addr::UNSPECIFIED.into()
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

        // sockets are open, root is not needed anymore
        drop_privileges()?;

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
            send_buf: Vec::with_capacity(packet::ICMP_HEADER_LEN + size.payload),
            recv_buf: vec![MaybeUninit::uninit(); RECV_BUF_LEN].into_boxed_slice(),
        })
    }

    fn send_probe(&mut self, probe: Probe) -> Result<()> {
        let ttl = u32::from(probe.ttl);
        let ipv6 = self.target.is_ipv6();
        if let Some((sock, _)) = &self.udp {
            set_ttl(sock, ipv6, ttl)?;
            let port = self.base_port.wrapping_add(probe.index);
            let dst: SockAddr = SocketAddr::new(self.target, port).into();
            send(sock, &self.payload, &dst)
        } else {
            set_ttl(&self.icmp, ipv6, ttl)?;
            packet::build_echo_request(
                &mut self.send_buf,
                ipv6,
                self.ident,
                probe.index,
                &self.payload,
            );
            send(&self.icmp, &self.send_buf, &self.target_addr)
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

    /// Reads replies until deadline or until all probes are answered.
    fn receive_until(&mut self, deadline: Instant, pending: &mut Pending<'_>) -> Result<()> {
        while pending.outstanding > 0 {
            let now = Instant::now();
            let Some(timeout) = deadline
                .checked_duration_since(now)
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
            if let Some(index) = self.probe_index(&parsed) {
                pending.record(index, from, received_at, parsed.kind);
            }
        }
        Ok(())
    }
}

impl Prober for UnixProber {
    fn run_batch(&mut self, probes: &[Probe]) -> Result<Vec<Option<Reply>>> {
        let mut pending = Pending::new(probes);
        let mut last_send = Instant::now();

        for (slot, &probe) in probes.iter().enumerate() {
            last_send = Instant::now();
            pending.sent_at[slot] = Some(last_send);
            self.send_probe(probe)?;
            // with -z we wait between probes, read replies meanwhile
            // so rtt is not wrong
            if !self.send_wait.is_zero() && slot + 1 < probes.len() {
                self.receive_until(last_send + self.send_wait, &mut pending)?;
            }
        }
        self.receive_until(last_send + self.wait, &mut pending)?;
        Ok(pending.replies)
    }
}

/// State of probes sent in one batch.
struct Pending<'a> {
    probes: &'a [Probe],
    slot_of: HashMap<u16, usize>,
    sent_at: Vec<Option<Instant>>,
    replies: Vec<Option<Reply>>,
    outstanding: usize,
}

impl<'a> Pending<'a> {
    fn new(probes: &'a [Probe]) -> Self {
        Self {
            probes,
            slot_of: probes
                .iter()
                .enumerate()
                .map(|(i, p)| (p.index, i))
                .collect(),
            sent_at: vec![None; probes.len()],
            replies: vec![None; probes.len()],
            outstanding: probes.len(),
        }
    }

    fn record(&mut self, index: u16, from: IpAddr, at: Instant, kind: packet::ReplyKind) {
        let Some(&slot) = self.slot_of.get(&index) else {
            return;
        };
        debug_assert_eq!(self.probes[slot].index, index);
        let Some(sent) = self.sent_at[slot] else {
            return;
        };
        if self.replies[slot].is_none() {
            self.replies[slot] = Some(Reply {
                from,
                rtt: at.saturating_duration_since(sent),
                kind,
            });
            self.outstanding -= 1;
        }
    }
}

fn set_ttl(sock: &Socket, ipv6: bool, ttl: u32) -> Result<()> {
    let r = if ipv6 {
        sock.set_unicast_hops_v6(ttl)
    } else {
        sock.set_ttl_v4(ttl)
    };
    r.map_err(Error::io("cannot set TTL"))
}

fn send(sock: &Socket, buf: &[u8], to: &SockAddr) -> Result<()> {
    loop {
        match sock.send_to(buf, to) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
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

/// If binary is setuid root, go back to the real user.
fn drop_privileges() -> Result<()> {
    // SAFETY: plain libc calls, nothing to check
    unsafe {
        let (gid, egid) = (libc::getgid(), libc::getegid());
        if gid != egid && libc::setgid(gid) != 0 {
            return Err(Error::io("cannot drop group privileges")(
                io::Error::last_os_error(),
            ));
        }
        let (uid, euid) = (libc::getuid(), libc::geteuid());
        if uid != euid && libc::setuid(uid) != 0 {
            return Err(Error::io("cannot drop user privileges")(
                io::Error::last_os_error(),
            ));
        }
    }
    Ok(())
}
