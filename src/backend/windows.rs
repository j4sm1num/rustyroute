//! Backend for Windows. Uses IcmpSendEcho from iphlpapi.dll like tracert does,
//! so no admin rights needed. Only ICMP is supported. The call is blocking,
//! so every probe runs in its own thread.

use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV6};
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY_LH, IP_FLAG_DF, IP_OPTION_INFORMATION, Icmp6CreateFile,
    Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2Ex,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET6, SOCKADDR_IN6};

use crate::cli::{Config, Method};
use crate::error::{Error, Result};
use crate::packet::{self, ReplyKind, Unreachable};
use crate::probe::{PacketSize, Probe, Prober, Reply};

// IP_STATUS codes from ipexport.h
mod status {
    pub const SUCCESS: u32 = 0;
    pub const DEST_NET_UNREACHABLE: u32 = 11002; // v6: no route
    pub const DEST_HOST_UNREACHABLE: u32 = 11003; // v6: address unreachable
    pub const DEST_PROT_UNREACHABLE: u32 = 11004; // v6: administratively prohibited
    pub const DEST_PORT_UNREACHABLE: u32 = 11005;
    pub const PACKET_TOO_BIG: u32 = 11009;
    pub const TTL_EXPIRED_TRANSIT: u32 = 11013;
}

// extra space in reply buffer (icmp error data + IO_STATUS_BLOCK)
const REPLY_EXTRA: usize = 8 + 576 + 64;

#[derive(Debug)]
pub struct WindowsProber {
    target: IpAddr,
    source: Option<IpAddr>,
    payload: Vec<u8>,
    timeout_ms: u32,
    send_wait: Duration,
    // IP_OPTION_INFORMATION flags, DF for -F
    flags: u8,
}

impl WindowsProber {
    pub fn new(cfg: &Config, target: IpAddr, size: PacketSize) -> Result<Self> {
        if cfg.method != Method::Icmp {
            return Err(Error::Unsupported(
                "only ICMP probes (-I) are supported on Windows",
            ));
        }
        if cfg.dont_fragment && target.is_ipv6() {
            return Err(Error::Unsupported("-F works only with IPv4 on Windows"));
        }
        // check that icmp works before we start
        IcmpHandle::open(target.is_ipv6())?;
        // the calls block for the whole timeout, so HERE/NEAR from -w can't apply
        let timeout_ms = u32::try_from(cfg.wait.max.as_millis())
            .unwrap_or(u32::MAX)
            .max(1);
        Ok(Self {
            target,
            source: cfg.source,
            payload: packet::make_payload(size.payload),
            timeout_ms,
            send_wait: cfg.send_wait,
            flags: if cfg.dont_fragment {
                IP_FLAG_DF as u8
            } else {
                0
            },
        })
    }

    fn probe_once(&self, ttl: u8) -> Result<Option<Reply>> {
        let handle = IcmpHandle::open(self.target.is_ipv6())?;
        let opts = IP_OPTION_INFORMATION {
            Ttl: ttl,
            Tos: 0,
            Flags: self.flags,
            OptionsSize: 0,
            OptionsData: ptr::null_mut(),
        };
        let reply_len = size_of::<ICMP_ECHO_REPLY>().max(size_of::<ICMPV6_ECHO_REPLY_LH>())
            + self.payload.len()
            + REPLY_EXTRA;
        // u64 so the buffer is aligned
        let mut buf = vec![0u64; reply_len.div_ceil(8)];
        let buf_bytes = u32::try_from(buf.len() * 8).expect("reply buffer fits u32");
        let payload_len =
            u16::try_from(self.payload.len()).expect("payload bounded by MAX_PACKET_LEN");

        let start = Instant::now();
        let (from, status) = match self.target {
            IpAddr::V4(dst) => {
                let src = match self.source {
                    Some(IpAddr::V4(s)) => s,
                    _ => Ipv4Addr::UNSPECIFIED,
                };
                // SAFETY: call is synchronous, all buffers live until it returns
                unsafe {
                    IcmpSendEcho2Ex(
                        handle.0,
                        ptr::null_mut(),
                        None,
                        ptr::null(),
                        u32::from_ne_bytes(src.octets()),
                        u32::from_ne_bytes(dst.octets()),
                        self.payload.as_ptr().cast::<c_void>(),
                        payload_len,
                        &raw const opts,
                        buf.as_mut_ptr().cast::<c_void>(),
                        buf_bytes,
                        self.timeout_ms,
                    );
                }
                // return value is not checked: on ttl expired windows can
                // return 0 but still fill the buffer, so we read the buffer
                // SAFETY: buffer is zeroed, aligned and big enough
                let r: ICMP_ECHO_REPLY = unsafe { ptr::read(buf.as_ptr().cast()) };
                (
                    IpAddr::V4(Ipv4Addr::from(r.Address.to_ne_bytes())),
                    r.Status,
                )
            }
            IpAddr::V6(dst) => {
                let src_addr = match self.source {
                    Some(IpAddr::V6(s)) => s,
                    _ => Ipv6Addr::UNSPECIFIED,
                };
                let src = sockaddr_in6(SocketAddrV6::new(src_addr, 0, 0, 0));
                let dst = sockaddr_in6(SocketAddrV6::new(dst, 0, 0, 0));
                // SAFETY: as above.
                unsafe {
                    Icmp6SendEcho2(
                        handle.0,
                        ptr::null_mut(),
                        None,
                        ptr::null(),
                        &raw const src,
                        &raw const dst,
                        self.payload.as_ptr().cast::<c_void>(),
                        payload_len,
                        &raw const opts,
                        buf.as_mut_ptr().cast::<c_void>(),
                        buf_bytes,
                        self.timeout_ms,
                    );
                }
                // SAFETY: same as above, struct is packed so read_unaligned
                let r: ICMPV6_ECHO_REPLY_LH = unsafe { ptr::read_unaligned(buf.as_ptr().cast()) };
                let words = r.Address.sin6_addr;
                let mut octets = [0u8; 16];
                for (chunk, w) in octets.chunks_exact_mut(2).zip(words) {
                    chunk.copy_from_slice(&w.to_ne_bytes());
                }
                (IpAddr::V6(Ipv6Addr::from(octets)), r.Status)
            }
        };
        let rtt = start.elapsed();

        if from.is_unspecified() {
            return Ok(None);
        }
        Ok(map_status(status, self.target.is_ipv6()).map(|kind| Reply { from, rtt, kind }))
    }
}

impl Prober for WindowsProber {
    fn run_batch(&mut self, probes: &[Probe]) -> Result<Vec<Option<Reply>>> {
        let this = &*self;
        thread::scope(|s| {
            let handles: Vec<_> = probes
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    if i > 0 && !this.send_wait.is_zero() {
                        thread::sleep(this.send_wait);
                    }
                    let ttl = p.ttl;
                    s.spawn(move || this.probe_once(ttl))
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or(Err(Error::Unsupported("probe thread panicked")))
                })
                .collect()
        })
    }
}

fn map_status(status: u32, ipv6: bool) -> Option<ReplyKind> {
    Some(match status {
        status::SUCCESS => ReplyKind::EchoReply,
        status::TTL_EXPIRED_TRANSIT => ReplyKind::TimeExceeded,
        status::DEST_NET_UNREACHABLE => ReplyKind::Unreachable(Unreachable::Network),
        status::DEST_HOST_UNREACHABLE => ReplyKind::Unreachable(Unreachable::Host),
        status::DEST_PROT_UNREACHABLE if ipv6 => {
            ReplyKind::Unreachable(Unreachable::AdminProhibited)
        }
        status::DEST_PROT_UNREACHABLE => ReplyKind::Unreachable(Unreachable::Protocol),
        status::DEST_PORT_UNREACHABLE => ReplyKind::Unreachable(Unreachable::Port),
        // windows doesn't pass the next-hop mtu through
        status::PACKET_TOO_BIG => ReplyKind::Unreachable(Unreachable::FragmentationNeeded(0)),
        _ => return None,
    })
}

fn sockaddr_in6(addr: SocketAddrV6) -> SOCKADDR_IN6 {
    // SAFETY: zeroed SOCKADDR_IN6 is valid
    let mut sa: SOCKADDR_IN6 = unsafe { zeroed() };
    sa.sin6_family = AF_INET6;
    sa.sin6_port = addr.port().to_be();
    sa.sin6_addr.u.Byte = addr.ip().octets();
    sa
}

/// ICMP handle, closed on drop.
struct IcmpHandle(HANDLE);

impl IcmpHandle {
    fn open(ipv6: bool) -> Result<Self> {
        // SAFETY: no arguments
        let h = unsafe {
            if ipv6 {
                Icmp6CreateFile()
            } else {
                IcmpCreateFile()
            }
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return Err(Error::io("cannot open ICMP handle")(
                io::Error::last_os_error(),
            ));
        }
        Ok(Self(h))
    }
}

impl Drop for IcmpHandle {
    fn drop(&mut self) {
        // SAFETY: handle is valid and closed only once
        unsafe { IcmpCloseHandle(self.0) };
    }
}
