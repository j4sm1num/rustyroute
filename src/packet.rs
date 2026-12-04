//! Building and parsing ICMP / ICMPv6 packets.
//!
//! All reads go through `slice::get`, so a bad packet is just ignored
//! and can't cause a panic.
//!
//! On Windows the system does this itself, only the types are used there.
#![cfg_attr(windows, allow(dead_code))]

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const IPV4_HEADER_LEN: usize = 20;
pub const IPV6_HEADER_LEN: usize = 40;
pub const ICMP_HEADER_LEN: usize = 8;
pub const UDP_HEADER_LEN: usize = 8;

const PROTO_ICMP: u8 = 1;
const PROTO_UDP: u8 = 17;
const PROTO_ICMPV6: u8 = 58;

mod v4 {
    pub const ECHO_REPLY: u8 = 0;
    pub const DEST_UNREACHABLE: u8 = 3;
    pub const ECHO_REQUEST: u8 = 8;
    pub const TIME_EXCEEDED: u8 = 11;
}

mod v6 {
    pub const DEST_UNREACHABLE: u8 = 1;
    pub const PACKET_TOO_BIG: u8 = 2;
    pub const TIME_EXCEEDED: u8 = 3;
    pub const ECHO_REQUEST: u8 = 128;
    pub const ECHO_REPLY: u8 = 129;
}

/// Destination unreachable reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreachable {
    Network,
    Host,
    Protocol,
    /// For udp probes this means we reached the target.
    Port,
    /// Packet too big and can't be fragmented. Holds the next-hop MTU
    /// if the router sent it, 0 if not (old routers, windows).
    FragmentationNeeded(u16),
    SourceRouteFailed,
    AdminProhibited,
    Other(u8),
}

impl Unreachable {
    fn from_v4_code(code: u8, next_hop_mtu: u16) -> Self {
        match code {
            0 | 6 | 11 => Self::Network,
            1 | 7 | 12 => Self::Host,
            2 => Self::Protocol,
            3 => Self::Port,
            4 => Self::FragmentationNeeded(next_hop_mtu),
            5 => Self::SourceRouteFailed,
            9 | 10 | 13 => Self::AdminProhibited,
            c => Self::Other(c),
        }
    }

    fn from_v6_code(code: u8) -> Self {
        match code {
            0 => Self::Network,
            1 | 5 | 6 => Self::AdminProhibited,
            3 => Self::Host,
            4 => Self::Port,
            c => Self::Other(c),
        }
    }
}

/// Marker like in traceroute output, e.g. `!H` or `!F-1400`.
/// Port unreachable is the normal end of a udp trace, so it prints nothing.
impl fmt::Display for Unreachable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Network => f.write_str("!N"),
            Self::Host => f.write_str("!H"),
            Self::Protocol => f.write_str("!P"),
            Self::Port => Ok(()),
            Self::FragmentationNeeded(0) => f.write_str("!F"),
            Self::FragmentationNeeded(mtu) => write!(f, "!F-{mtu}"),
            Self::SourceRouteFailed => f.write_str("!S"),
            Self::AdminProhibited => f.write_str("!X"),
            Self::Other(c) => write!(f, "!<{c}>"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyKind {
    /// ttl expired on some router
    TimeExceeded,
    /// target answered the ping
    EchoReply,
    Unreachable(Unreachable),
}

/// What we use to find out which probe the reply belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeKey {
    Echo { ident: u16, seq: u16 },
    Udp { src_port: u16, dst_port: u16 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parsed {
    pub kind: ReplyKind,
    pub key: ProbeKey,
    /// Where the original probe was sent. None for echo reply.
    pub probe_dst: Option<IpAddr>,
}

/// Internet checksum (RFC 1071).
pub fn checksum(data: &[u8]) -> u16 {
    let mut chunks = data.chunks_exact(2);
    let mut sum: u32 = chunks
        .by_ref()
        .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
        .sum();
    if let [last] = chunks.remainder() {
        sum += u32::from(*last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Writes echo request into `out`.
/// For ICMPv6 checksum stays 0, the kernel fills it in.
pub fn build_echo_request(out: &mut Vec<u8>, ipv6: bool, ident: u16, seq: u16, payload: &[u8]) {
    out.clear();
    out.reserve(ICMP_HEADER_LEN + payload.len());
    out.push(if ipv6 {
        v6::ECHO_REQUEST
    } else {
        v4::ECHO_REQUEST
    });
    out.push(0); // code
    out.extend_from_slice(&[0, 0]); // checksum, filled below
    out.extend_from_slice(&ident.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(payload);
    if !ipv6 {
        let sum = checksum(out);
        out[2..4].copy_from_slice(&sum.to_be_bytes());
    }
}

/// Payload bytes, easy to spot in wireshark.
pub fn make_payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| 0x40 + (i % 0x40) as u8).collect()
}

fn be16(buf: &[u8], at: usize) -> Option<u16> {
    let b = buf.get(at..at + 2)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

fn ipv4_at(buf: &[u8], at: usize) -> Option<Ipv4Addr> {
    let b: [u8; 4] = buf.get(at..at + 4)?.try_into().ok()?;
    Some(Ipv4Addr::from(b))
}

fn ipv6_at(buf: &[u8], at: usize) -> Option<Ipv6Addr> {
    let b: [u8; 16] = buf.get(at..at + 16)?.try_into().ok()?;
    Some(Ipv6Addr::from(b))
}

/// Checks ipv4 header, returns (header_len, protocol).
fn ipv4_header(buf: &[u8]) -> Option<(usize, u8)> {
    let first = *buf.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(first & 0x0f) * 4;
    if ihl < IPV4_HEADER_LEN || buf.len() < ihl {
        return None;
    }
    Some((ihl, buf[9]))
}

/// Gets probe id from the original packet that is copied inside icmp error.
fn quoted_key(proto: u8, transport: &[u8], echo_type: u8) -> Option<ProbeKey> {
    match proto {
        PROTO_UDP => Some(ProbeKey::Udp {
            src_port: be16(transport, 0)?,
            dst_port: be16(transport, 2)?,
        }),
        PROTO_ICMP | PROTO_ICMPV6 if *transport.first()? == echo_type => Some(ProbeKey::Echo {
            ident: be16(transport, 4)?,
            seq: be16(transport, 6)?,
        }),
        _ => None,
    }
}

/// Parse packet from raw ipv4 socket (it starts with ip header).
pub fn parse_icmpv4(packet: &[u8]) -> Option<Parsed> {
    let (ihl, proto) = ipv4_header(packet)?;
    if proto != PROTO_ICMP {
        return None;
    }
    let icmp = &packet[ihl..];
    let (ty, code) = (*icmp.first()?, *icmp.get(1)?);

    let kind = match ty {
        v4::ECHO_REPLY => {
            return Some(Parsed {
                kind: ReplyKind::EchoReply,
                key: ProbeKey::Echo {
                    ident: be16(icmp, 4)?,
                    seq: be16(icmp, 6)?,
                },
                probe_dst: None,
            });
        }
        v4::TIME_EXCEEDED => ReplyKind::TimeExceeded,
        // next-hop mtu sits in the unused half of the header (rfc 1191)
        v4::DEST_UNREACHABLE => {
            ReplyKind::Unreachable(Unreachable::from_v4_code(code, be16(icmp, 6).unwrap_or(0)))
        }
        _ => return None,
    };

    let inner = icmp.get(ICMP_HEADER_LEN..)?;
    let (inner_ihl, inner_proto) = ipv4_header(inner)?;
    let probe_dst = ipv4_at(inner, 16)?;
    let key = quoted_key(inner_proto, &inner[inner_ihl..], v4::ECHO_REQUEST)?;
    Some(Parsed {
        kind,
        key,
        probe_dst: Some(IpAddr::V4(probe_dst)),
    })
}

/// Parse packet from raw ipv6 socket (no ip header here, starts with icmp).
pub fn parse_icmpv6(icmp: &[u8]) -> Option<Parsed> {
    let (ty, code) = (*icmp.first()?, *icmp.get(1)?);

    let kind = match ty {
        v6::ECHO_REPLY => {
            return Some(Parsed {
                kind: ReplyKind::EchoReply,
                key: ProbeKey::Echo {
                    ident: be16(icmp, 4)?,
                    seq: be16(icmp, 6)?,
                },
                probe_dst: None,
            });
        }
        v6::TIME_EXCEEDED => ReplyKind::TimeExceeded,
        v6::DEST_UNREACHABLE => ReplyKind::Unreachable(Unreachable::from_v6_code(code)),
        // routers never fragment ipv6, they send this instead. mtu is 32 bit here
        v6::PACKET_TOO_BIG => {
            let mtu = (u32::from(be16(icmp, 4)?) << 16) | u32::from(be16(icmp, 6)?);
            ReplyKind::Unreachable(Unreachable::FragmentationNeeded(
                u16::try_from(mtu).unwrap_or(u16::MAX),
            ))
        }
        _ => return None,
    };

    let inner = icmp.get(ICMP_HEADER_LEN..)?;
    if *inner.first()? >> 4 != 6 {
        return None;
    }
    let next_header = *inner.get(6)?;
    let probe_dst = ipv6_at(inner, 24)?;
    // we don't send extension headers so udp/icmp goes right after
    let transport = inner.get(IPV6_HEADER_LEN..)?;
    let key = quoted_key(next_header, transport, v6::ECHO_REQUEST)?;
    Some(Parsed {
        kind,
        key,
        probe_dst: Some(IpAddr::V6(probe_dst)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_header_bytes(proto: u8, src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut h = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0];
        h.extend_from_slice(&src);
        h.extend_from_slice(&dst);
        h
    }

    fn ipv6_header_bytes(next: u8, dst: Ipv6Addr) -> Vec<u8> {
        let mut h = vec![0x60, 0, 0, 0, 0, 0, next, 1];
        h.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        h.extend_from_slice(&dst.octets());
        h
    }

    #[test]
    fn checksum_matches_rfc1071_example() {
        // example from rfc 1071
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&data), !0xddf2);
    }

    #[test]
    fn echo_request_checksum_verifies() {
        let mut pkt = Vec::new();
        build_echo_request(&mut pkt, false, 0x1234, 7, &make_payload(33));
        assert_eq!(pkt[0], v4::ECHO_REQUEST);
        assert_eq!(checksum(&pkt), 0);
        assert_eq!(&pkt[4..8], &[0x12, 0x34, 0, 7]);
    }

    #[test]
    fn parses_v4_echo_reply() {
        let mut pkt = ipv4_header_bytes(PROTO_ICMP, [8, 8, 8, 8], [10, 0, 0, 1]);
        pkt.extend_from_slice(&[v4::ECHO_REPLY, 0, 0, 0, 0xab, 0xcd, 0, 42]);
        let p = parse_icmpv4(&pkt).unwrap();
        assert_eq!(p.kind, ReplyKind::EchoReply);
        assert_eq!(
            p.key,
            ProbeKey::Echo {
                ident: 0xabcd,
                seq: 42
            }
        );
    }

    #[test]
    fn parses_v4_time_exceeded_quoting_udp() {
        let mut pkt = ipv4_header_bytes(PROTO_ICMP, [10, 0, 0, 254], [10, 0, 0, 1]);
        pkt.extend_from_slice(&[v4::TIME_EXCEEDED, 0, 0, 0, 0, 0, 0, 0]);
        pkt.extend_from_slice(&ipv4_header_bytes(PROTO_UDP, [10, 0, 0, 1], [1, 1, 1, 1]));
        pkt.extend_from_slice(&[0xc0, 0x00, 0x82, 0x9a, 0, 0, 0, 0]);
        let p = parse_icmpv4(&pkt).unwrap();
        assert_eq!(p.kind, ReplyKind::TimeExceeded);
        assert_eq!(
            p.key,
            ProbeKey::Udp {
                src_port: 0xc000,
                dst_port: 33434
            }
        );
        assert_eq!(p.probe_dst, Some("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn parses_v4_port_unreachable_quoting_echo() {
        let mut pkt = ipv4_header_bytes(PROTO_ICMP, [1, 1, 1, 1], [10, 0, 0, 1]);
        pkt.extend_from_slice(&[v4::DEST_UNREACHABLE, 1, 0, 0, 0, 0, 0, 0]);
        pkt.extend_from_slice(&ipv4_header_bytes(PROTO_ICMP, [10, 0, 0, 1], [1, 1, 1, 1]));
        pkt.extend_from_slice(&[v4::ECHO_REQUEST, 0, 0, 0, 0, 1, 0, 2]);
        let p = parse_icmpv4(&pkt).unwrap();
        assert_eq!(p.kind, ReplyKind::Unreachable(Unreachable::Host));
        assert_eq!(p.key, ProbeKey::Echo { ident: 1, seq: 2 });
    }

    #[test]
    fn parses_v6_time_exceeded_quoting_echo() {
        let dst: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut pkt = vec![v6::TIME_EXCEEDED, 0, 0, 0, 0, 0, 0, 0];
        pkt.extend_from_slice(&ipv6_header_bytes(PROTO_ICMPV6, dst));
        pkt.extend_from_slice(&[v6::ECHO_REQUEST, 0, 0, 0, 0x11, 0x22, 0, 9]);
        let p = parse_icmpv6(&pkt).unwrap();
        assert_eq!(p.kind, ReplyKind::TimeExceeded);
        assert_eq!(
            p.key,
            ProbeKey::Echo {
                ident: 0x1122,
                seq: 9
            }
        );
        assert_eq!(p.probe_dst, Some(IpAddr::V6(dst)));
    }

    #[test]
    fn v6_port_unreachable_marks_destination() {
        let dst: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut pkt = vec![v6::DEST_UNREACHABLE, 4, 0, 0, 0, 0, 0, 0];
        pkt.extend_from_slice(&ipv6_header_bytes(PROTO_UDP, dst));
        pkt.extend_from_slice(&[0x80, 0x00, 0x82, 0x9b, 0, 0, 0, 0]);
        let p = parse_icmpv6(&pkt).unwrap();
        assert_eq!(p.kind, ReplyKind::Unreachable(Unreachable::Port));
    }

    #[test]
    fn v4_frag_needed_keeps_next_hop_mtu() {
        let mut pkt = ipv4_header_bytes(PROTO_ICMP, [10, 0, 0, 254], [10, 0, 0, 1]);
        // code 4, mtu 1400 = 0x0578
        pkt.extend_from_slice(&[v4::DEST_UNREACHABLE, 4, 0, 0, 0, 0, 0x05, 0x78]);
        pkt.extend_from_slice(&ipv4_header_bytes(PROTO_UDP, [10, 0, 0, 1], [1, 1, 1, 1]));
        pkt.extend_from_slice(&[0xc0, 0x00, 0x82, 0x9a, 0, 0, 0, 0]);
        let p = parse_icmpv4(&pkt).unwrap();
        let kind = ReplyKind::Unreachable(Unreachable::FragmentationNeeded(1400));
        assert_eq!(p.kind, kind);
        assert_eq!(
            Unreachable::FragmentationNeeded(1400).to_string(),
            "!F-1400"
        );
        assert_eq!(Unreachable::FragmentationNeeded(0).to_string(), "!F");
        assert_eq!(Unreachable::Port.to_string(), "");
    }

    #[test]
    fn parses_v6_packet_too_big() {
        let dst: Ipv6Addr = "2001:db8::1".parse().unwrap();
        // mtu 1280
        let mut pkt = vec![v6::PACKET_TOO_BIG, 0, 0, 0, 0, 0, 0x05, 0x00];
        pkt.extend_from_slice(&ipv6_header_bytes(PROTO_ICMPV6, dst));
        pkt.extend_from_slice(&[v6::ECHO_REQUEST, 0, 0, 0, 0x11, 0x22, 0, 9]);
        let p = parse_icmpv6(&pkt).unwrap();
        assert_eq!(
            p.kind,
            ReplyKind::Unreachable(Unreachable::FragmentationNeeded(1280))
        );
        assert_eq!(p.probe_dst, Some(IpAddr::V6(dst)));
    }

    #[test]
    fn ignores_unrelated_and_truncated_packets() {
        // other icmp types, garbage, cut packets
        assert_eq!(parse_icmpv6(&[135, 0, 0, 0]), None);
        assert_eq!(parse_icmpv6(&[v6::ECHO_REQUEST, 0, 0, 0, 0, 0, 0, 0]), None);
        assert_eq!(parse_icmpv4(&[]), None);
        assert_eq!(parse_icmpv4(&[0x4f; 10]), None);

        let mut pkt = ipv4_header_bytes(PROTO_ICMP, [1; 4], [2; 4]);
        pkt.extend_from_slice(&[v4::TIME_EXCEEDED, 0, 0, 0, 0, 0, 0, 0]);
        pkt.extend_from_slice(&ipv4_header_bytes(PROTO_UDP, [2; 4], [3; 4]));
        for cut in 0..pkt.len() {
            assert_eq!(parse_icmpv4(&pkt[..cut]), None, "cut at {cut}");
        }
    }
}
