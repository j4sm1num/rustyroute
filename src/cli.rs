//! Command line args and their validation.

use std::net::IpAddr;
use std::time::Duration;

use clap::{Parser, ValueEnum};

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

    /// How long to wait for a reply, as in Linux traceroute: at most MAX seconds,
    /// but only HERE times the RTT of a reply from the same hop and NEAR times
    /// the RTT of a reply from a later hop, when there is one. 0 turns HERE or
    /// NEAR off. Only MAX applies on Windows.
    #[arg(
        short = 'w',
        long = "wait",
        value_name = "MAX[,HERE,NEAR]",
        default_value = "5,3,10",
        value_parser = parse_wait
    )]
    wait: Wait,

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
    #[arg(short = 'n')]
    numeric: bool,

    /// Don't fragment probes. A hop that can't pass them shows `!F-<mtu>`.
    #[arg(short = 'F', long = "dont-fragment")]
    dont_fragment: bool,
}

/// Reply timeout, see `-w` above.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Wait {
    pub max: Duration,
    #[cfg_attr(windows, allow(dead_code))]
    pub here: f64,
    #[cfg_attr(windows, allow(dead_code))]
    pub near: f64,
}

fn parse_wait(s: &str) -> std::result::Result<Wait, String> {
    let num = |part: Option<&str>, name: &str, default: f64, max: f64| {
        let Some(part) = part else {
            return Ok(default);
        };
        match part.trim().parse::<f64>() {
            Ok(v) if v.is_finite() && (0.0..=max).contains(&v) => Ok(v),
            _ => Err(format!("{name} must be a number from 0 to {max}")),
        }
    };
    let mut parts = s.split(',');
    let max = num(parts.next(), "MAX", 5.0, 60.0)?;
    if max == 0.0 {
        return Err("MAX must be above 0".into());
    }
    let here = num(parts.next(), "HERE", 3.0, 100.0)?;
    let near = num(parts.next(), "NEAR", 10.0, 100.0)?;
    if parts.next().is_some() {
        return Err("expected MAX[,HERE,NEAR]".into());
    }
    Ok(Wait {
        max: Duration::from_secs_f64(max),
        here,
        near,
    })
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
    pub wait: Wait,
    pub sim_queries: u16,
    pub send_wait: Duration,
    // not used on windows (no udp there)
    #[cfg_attr(windows, allow(dead_code))]
    pub port: u16,
    pub source: Option<IpAddr>,
    pub numeric: bool,
    // full packet size with ip header, None = default
    pub packet_len: Option<usize>,
    pub dont_fragment: bool,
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

        // every udp probe goes to its own port: base + probe number
        if method == Method::Udp {
            let probes = (u32::from(a.max_ttl) - u32::from(a.first_ttl) + 1) * u32::from(a.queries);
            if a.port == 0 || u32::from(a.port) + probes - 1 > u32::from(u16::MAX) {
                return invalid("UDP ports would run past 65535, use a lower -p");
            }
        }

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
            wait: a.wait,
            sim_queries: a.sim_queries,
            send_wait: Duration::from_millis(a.send_wait_ms),
            port: a.port,
            source: a.source,
            numeric: a.numeric,
            packet_len: a.packet_len,
            dont_fragment: a.dont_fragment,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Config> {
        let argv = std::iter::once("rustyroute").chain(args.iter().copied());
        match Args::try_parse_from(argv) {
            Ok(a) => Config::try_from_args(a),
            Err(e) => Err(Error::InvalidArgument(e.to_string())),
        }
    }

    #[test]
    fn definition_is_valid() {
        <Args as clap::CommandFactory>::command().debug_assert();
    }

    #[test]
    fn wait_like_linux_traceroute() {
        let w = |s: &str| parse(&["-w", s, "h"]).map(|c| c.wait);
        let default = parse(&["h"]).unwrap().wait;
        assert_eq!(
            default,
            Wait {
                max: Duration::from_secs(5),
                here: 3.0,
                near: 10.0
            }
        );
        // only MAX given: HERE and NEAR keep their defaults
        assert_eq!(
            w("2").unwrap(),
            Wait {
                max: Duration::from_secs(2),
                ..default
            }
        );
        assert_eq!(
            w("1.5,0,0").unwrap(),
            Wait {
                max: Duration::from_millis(1500),
                here: 0.0,
                near: 0.0
            }
        );
        assert!(w("0").is_err());
        assert!(w("5,3,10,1").is_err());
        assert!(w("5,-1").is_err());
        assert!(w("inf").is_err());
    }

    #[test]
    fn udp_ports_must_fit() {
        // 30 hops * 3 queries = ports 65400..65489
        assert!(parse(&["-U", "-p", "65400", "h"]).is_ok());
        assert!(parse(&["-U", "-p", "65500", "h"]).is_err());
        assert!(parse(&["-U", "-p", "0", "h"]).is_err());
        // icmp doesn't use ports
        assert!(parse(&["-I", "-p", "65500", "h"]).is_ok());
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
        assert!(parse(&["-F", "h"]).unwrap().dont_fragment);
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
