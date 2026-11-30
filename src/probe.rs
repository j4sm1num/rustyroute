//! Probe types and the `Prober` trait (implemented for each OS).

use std::net::IpAddr;
use std::time::Duration;

use crate::cli::Method;
use crate::error::Result;
pub use crate::packet::ReplyKind;
use crate::packet::{ICMP_HEADER_LEN, IPV4_HEADER_LEN, IPV6_HEADER_LEN, UDP_HEADER_LEN};

/// `index` goes into icmp seq / udp port so we can match the reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probe {
    pub index: u16,
    pub ttl: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply {
    pub from: IpAddr,
    pub rtt: Duration,
    pub kind: ReplyKind,
}

pub trait Prober {
    /// Send all probes and wait for replies.
    /// Result has same order as `probes`, None = timeout.
    fn run_batch(&mut self, probes: &[Probe]) -> Result<Vec<Option<Reply>>>;
}

/// Packet size. Default is 60 bytes for ipv4 and 80 for ipv6 (like linux traceroute).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketSize {
    pub payload: usize,
    pub total: usize,
}

impl PacketSize {
    pub fn new(requested_total: Option<usize>, ipv6: bool, method: Method) -> Self {
        let ip = if ipv6 {
            IPV6_HEADER_LEN
        } else {
            IPV4_HEADER_LEN
        };
        let l4 = match method {
            Method::Icmp => ICMP_HEADER_LEN,
            Method::Udp => UDP_HEADER_LEN,
        };
        let default_total = if ipv6 { 80 } else { 60 };
        let total = requested_total.unwrap_or(default_total).max(ip + l4);
        Self {
            payload: total - ip - l4,
            total,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_size_defaults_and_clamping() {
        assert_eq!(
            PacketSize::new(None, false, Method::Icmp),
            PacketSize {
                payload: 32,
                total: 60
            }
        );
        assert_eq!(
            PacketSize::new(None, true, Method::Udp),
            PacketSize {
                payload: 32,
                total: 80
            }
        );
        assert_eq!(
            PacketSize::new(Some(0), false, Method::Udp),
            PacketSize {
                payload: 0,
                total: 28
            }
        );
    }
}
