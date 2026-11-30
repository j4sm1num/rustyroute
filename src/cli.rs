//! Command line args and their validation.

use std::net::IpAddr;
use std::time::Duration;

use clap::{ArgAction, Parser, ValueEnum};

use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Method {
    /// ICMP Echo Request (like Windows `tracert` and `traceroute -I`).
    Icmp,
    /// UDP datagrams to high, likely unused ports (classic `traceroute`).
    Udp,
}

impl Method {
    /// UDP on unix like traceroute, ICMP on windows like tracert.
    pub const fn platform_default() -> Self {
        if cfg!(windows) { Self::Icmp } else { Self::Udp }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "rustyroute",
    version,
    about = "Print the route packets take to a network host",
    after_help = "Requires raw-socket privileges on Unix (root or CAP_NET_RAW)."
)]
#[allow(clippy::struct_excessive_bools)]
struct Args {
    /// Destination host name or IP address.
    host: String,

    /// Total size of the probe packet in bytes, including IP header.
    packet_len: Option<usize>,

    /// Use IPv4 only.
    #[arg(short = '4', conflicts_with = "ipv6")]
    ipv4: bool,

    /// Use IPv6 only.
    #[arg(short = '6')]
    ipv6: bool,

    /// Use ICMP Echo probes (shortcut for `-M icmp`).
    #[arg(short = 'I', long = "icmp", conflicts_with_all = ["udp", "method"])]
    icmp: bool,

    /// Use UDP probes (shortcut for `-M udp`).
    #[arg(short = 'U', long = "udp", conflicts_with = "method")]
    udp: bool,

    /// Probe method.
    #[arg(short = 'M', long, value_enum)]
    method: Option<Method>,

    /// TTL (hop limit) to start from.
    #[arg(short = 'f', long = "first", default_value_t = 1)]
    first_ttl: u8,

    /// Maximum number of hops (max TTL) to probe.
    #[arg(short = 'm', long = "max-hops", default_value_t = 30)]
    max_ttl: u8,

    /// Number of probes per hop.
    #[arg(short = 'q', long = "queries", default_value_t = 3)]
    queries: u8,

    /// Seconds to wait for a response to a probe.
    #[arg(short = 'w', long = "wait", default_value_t = 5.0)]
    wait: f64,

    /// Number of probes in flight simultaneously.
    #[arg(short = 'N', long = "sim-queries", default_value_t = 16)]
    sim_queries: u16,

    /// Minimal pause between probes, in milliseconds.
    #[arg(short = 'z', long = "sendwait", default_value_t = 0)]
    send_wait_ms: u64,

    /// Base UDP destination port (incremented for each probe).
    #[arg(short = 'p', long = "port", default_value_t = 33434)]
    port: u16,

    /// Source address to send probes from.
    #[arg(short = 's', long = "source")]
    source: Option<IpAddr>,

    /// Print hop addresses numerically; skip reverse DNS lookups.
    #[arg(short = 'n', action = ArgAction::SetTrue)]
    numeric: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Any,
    V4,
    V6,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub host: String,
    pub family: Family,
    pub method: Method,
    pub first_ttl: u8,
    pub max_ttl: u8,
    pub queries: u8,
    pub wait: Duration,
    pub sim_queries: u16,
    pub send_wait: Duration,
    // not used on windows (no udp there)
    #[cfg_attr(windows, allow(dead_code))]
    pub port: u16,
    pub source: Option<IpAddr>,
    pub numeric: bool,
    // full packet size with ip header, None = default
    pub packet_len: Option<usize>,
}

// ethernet mtu
pub const MAX_PACKET_LEN: usize = 1500;

impl Config {
    pub fn from_env() -> Result<Self> {
        Self::try_from_args(Args::parse())
    }

    fn try_from_args(a: Args) -> Result<Self> {
        let invalid = |msg: &str| Err(Error::InvalidArgument(msg.to_owned()));

        if a.first_ttl == 0 {
            return invalid("first TTL must be at least 1");
        }
        if a.max_ttl == 0 {
            return invalid("max hops must be at least 1");
        }
        if a.first_ttl > a.max_ttl {
            return invalid("first TTL must not exceed max hops");
        }
        if !(1..=10).contains(&a.queries) {
            return invalid("number of queries per hop must be between 1 and 10");
        }
        if a.sim_queries == 0 {
            return invalid("simultaneous queries must be at least 1");
        }
        if !a.wait.is_finite() || a.wait <= 0.0 || a.wait > 60.0 {
            return invalid("wait time must be in (0, 60] seconds");
        }
        if a.send_wait_ms > 10_000 {
            return invalid("send wait must not exceed 10000 ms");
        }
        if let Some(len) = a.packet_len {
            if len > MAX_PACKET_LEN {
                return invalid("packet length must not exceed 1500 bytes");
            }
        }

        let method = if a.icmp {
            Method::Icmp
        } else if a.udp {
            Method::Udp
        } else {
            a.method.unwrap_or_else(Method::platform_default)
        };

        let family = match (a.ipv4, a.ipv6) {
            (true, _) => Family::V4,
            (_, true) => Family::V6,
            _ => Family::Any,
        };
        if let Some(src) = a.source {
            if (family == Family::V4 && src.is_ipv6()) || (family == Family::V6 && src.is_ipv4()) {
                return invalid("source address family conflicts with -4/-6");
            }
        }

        Ok(Self {
            host: a.host,
            family,
            method,
            first_ttl: a.first_ttl,
            max_ttl: a.max_ttl,
            queries: a.queries,
            wait: Duration::from_secs_f64(a.wait),
            sim_queries: a.sim_queries,
            send_wait: Duration::from_millis(a.send_wait_ms),
            port: a.port,
            source: a.source,
            numeric: a.numeric,
            packet_len: a.packet_len,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Config> {
        let argv = std::iter::once("rustyroute").chain(args.iter().copied());
        Config::try_from_args(Args::try_parse_from(argv).expect("clap parse"))
    }

    #[test]
    fn defaults() {
        let c = parse(&["example.com"]).unwrap();
        assert_eq!(c.first_ttl, 1);
        assert_eq!(c.max_ttl, 30);
        assert_eq!(c.queries, 3);
        assert_eq!(c.method, Method::platform_default());
        assert_eq!(c.family, Family::Any);
    }

    #[test]
    fn method_shortcuts() {
        assert_eq!(parse(&["-I", "h"]).unwrap().method, Method::Icmp);
        assert_eq!(parse(&["-U", "h"]).unwrap().method, Method::Udp);
        assert_eq!(parse(&["-M", "icmp", "h"]).unwrap().method, Method::Icmp);
    }

    #[test]
    fn rejects_bad_ranges() {
        assert!(parse(&["-f", "10", "-m", "5", "h"]).is_err());
        assert!(parse(&["-q", "0", "h"]).is_err());
        assert!(parse(&["-w", "0", "h"]).is_err());
        assert!(parse(&["-w", "NaN", "h"]).is_err());
        assert!(parse(&["h", "100000"]).is_err());
        assert!(parse(&["-4", "-s", "::1", "h"]).is_err());
    }
}
