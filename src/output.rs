//! Output, same format as traceroute:
//!
//! ```text
//!  1  gateway (192.168.1.1)  0.512 ms  0.433 ms  0.401 ms
//!  2  * * *
//!  3  10.0.0.1 (10.0.0.1)  9.870 ms 10.0.0.2 (10.0.0.2)  10.102 ms *
//! ```

use std::fmt::Write as _;
use std::io::{self, Write};
use std::net::IpAddr;

use crate::packet::Unreachable;
use crate::probe::ReplyKind;
use crate::trace::Hop;

pub fn header(
    out: &mut impl Write,
    host: &str,
    target: IpAddr,
    max_ttl: u8,
    packet_len: usize,
) -> io::Result<()> {
    writeln!(
        out,
        "rustyroute to {host} ({target}), {max_ttl} hops max, {packet_len} byte packets"
    )
}

/// One line for a hop. `name_of` returns hostname for ip (or None).
pub fn format_hop<'a>(hop: &Hop, mut name_of: impl FnMut(IpAddr) -> Option<&'a str>) -> String {
    let mut line = format!("{:>2} ", hop.ttl);
    let mut last_from: Option<IpAddr> = None;

    for reply in &hop.replies {
        let Some(r) = reply else {
            line.push_str(" *");
            continue;
        };
        // write to String never fails
        if last_from != Some(r.from) {
            let _ = match name_of(r.from) {
                Some(name) => write!(line, " {name} ({})", r.from),
                None => write!(line, " {0} ({0})", r.from),
            };
            last_from = Some(r.from);
        }
        let _ = write!(line, "  {:.3} ms", r.rtt.as_secs_f64() * 1000.0);
        match r.kind {
            ReplyKind::Unreachable(Unreachable::Port)
            | ReplyKind::TimeExceeded
            | ReplyKind::EchoReply => {}
            ReplyKind::Unreachable(u) => {
                let _ = write!(line, " {u}");
            }
        }
    }
    line
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::probe::Reply;

    #[allow(clippy::unnecessary_wraps)]
    fn reply(last: u8, us: u64, kind: ReplyKind) -> Option<Reply> {
        Some(Reply {
            from: IpAddr::from([10, 0, 0, last]),
            rtt: Duration::from_micros(us),
            kind,
        })
    }

    #[test]
    fn formats_like_traceroute() {
        let hop = Hop {
            ttl: 3,
            replies: vec![
                reply(1, 1234, ReplyKind::TimeExceeded),
                reply(1, 1500, ReplyKind::TimeExceeded),
                None,
                reply(2, 2000, ReplyKind::Unreachable(Unreachable::Host)),
            ],
        };
        let line = format_hop(&hop, |ip| {
            (ip == IpAddr::from([10, 0, 0, 1])).then_some("gw.lan")
        });
        assert_eq!(
            line,
            " 3  gw.lan (10.0.0.1)  1.234 ms  1.500 ms * 10.0.0.2 (10.0.0.2)  2.000 ms !H"
        );
    }

    #[test]
    fn shows_mtu_from_frag_needed() {
        let hop = Hop {
            ttl: 4,
            replies: vec![reply(
                9,
                500,
                ReplyKind::Unreachable(Unreachable::FragmentationNeeded(1400)),
            )],
        };
        assert_eq!(
            format_hop(&hop, |_| None),
            " 4  10.0.0.9 (10.0.0.9)  0.500 ms !F-1400"
        );
    }

    #[test]
    fn formats_silent_hop() {
        let hop = Hop {
            ttl: 12,
            replies: vec![None, None, None],
        };
        assert_eq!(format_hop(&hop, |_| None), "12  * * *");
    }
}
