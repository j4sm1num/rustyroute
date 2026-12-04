//! Main trace loop. Sends probes for several hops at once (like `-N` in
//! linux traceroute), groups replies by hop and stops at the target.

use std::net::IpAddr;

use crate::cli::Config;
use crate::error::Result;
use crate::probe::{Probe, Prober, Reply, ReplyKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    pub ttl: u8,
    /// one per query, None = timeout
    pub replies: Vec<Option<Reply>>,
}

impl Hop {
    /// true if some probe got to the target
    pub fn reached(&self, target: IpAddr) -> bool {
        self.answered()
            .any(|r| r.from == target && r.kind != ReplyKind::TimeExceeded)
    }

    /// Stop here if target answered or all answers are "unreachable".
    fn is_terminal(&self, target: IpAddr) -> bool {
        if self.reached(target) {
            return true;
        }
        let mut answered = self.answered().peekable();
        answered.peek().is_some() && answered.all(|r| matches!(r.kind, ReplyKind::Unreachable(_)))
    }

    fn answered(&self) -> impl Iterator<Item = &Reply> {
        self.replies.iter().flatten()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Reached,
    NotReached,
}

/// Runs the trace. `on_hops` gets called for every batch of finished hops.
pub fn run(
    cfg: &Config,
    target: IpAddr,
    prober: &mut dyn Prober,
    mut on_hops: impl FnMut(&[Hop]) -> Result<()>,
) -> Result<Outcome> {
    let queries = cfg.queries;
    let hops_per_batch = (usize::from(cfg.sim_queries) / usize::from(queries)).max(1);
    let ttls: Vec<u8> = (cfg.first_ttl..=cfg.max_ttl).collect();

    for chunk in ttls.chunks(hops_per_batch) {
        let probes: Vec<Probe> = chunk
            .iter()
            .flat_map(|&ttl| {
                (0..queries).map(move |q| Probe {
                    // max 255 * 10, fits in u16
                    index: u16::from(ttl - cfg.first_ttl) * u16::from(queries) + u16::from(q),
                    ttl,
                })
            })
            .collect();

        let replies = prober.run_batch(&probes)?;
        debug_assert_eq!(replies.len(), probes.len());

        let mut hops: Vec<Hop> = chunk
            .iter()
            .zip(replies.chunks(usize::from(queries)))
            .map(|(&ttl, r)| Hop {
                ttl,
                replies: r.to_vec(),
            })
            .collect();

        if let Some(end) = hops.iter().position(|h| h.is_terminal(target)) {
            let reached = hops[end].reached(target);
            hops.truncate(end + 1);
            on_hops(&hops)?;
            return Ok(if reached {
                Outcome::Reached
            } else {
                Outcome::NotReached
            });
        }
        on_hops(&hops)?;
    }
    Ok(Outcome::NotReached)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::cli::{Family, Method, Wait};
    use crate::packet::Unreachable;

    const TARGET: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 99));

    // fake network: router 10.0.0.<ttl> on each hop, `silent` hops don't answer
    struct FakeNet {
        dest_ttl: u8,
        silent: Vec<u8>,
        dest_kind: ReplyKind,
        batches: usize,
    }

    impl Prober for FakeNet {
        fn run_batch(&mut self, probes: &[Probe]) -> Result<Vec<Option<Reply>>> {
            self.batches += 1;
            Ok(probes
                .iter()
                .map(|p| {
                    if self.silent.contains(&p.ttl) {
                        return None;
                    }
                    let (from, kind) = if p.ttl >= self.dest_ttl {
                        (TARGET, self.dest_kind)
                    } else {
                        (IpAddr::from([10, 0, 0, p.ttl]), ReplyKind::TimeExceeded)
                    };
                    Some(Reply {
                        from,
                        rtt: Duration::from_millis(u64::from(p.ttl)),
                        kind,
                    })
                })
                .collect())
        }
    }

    fn config(sim_queries: u16) -> Config {
        Config {
            host: "t".into(),
            family: Family::Any,
            method: Method::Icmp,
            first_ttl: 1,
            max_ttl: 30,
            queries: 3,
            wait: Wait {
                max: Duration::from_secs(1),
                here: 3.0,
                near: 10.0,
            },
            sim_queries,
            send_wait: Duration::ZERO,
            port: 33434,
            source: None,
            numeric: true,
            packet_len: None,
            dont_fragment: false,
        }
    }

    fn collect(cfg: &Config, net: &mut FakeNet) -> (Outcome, Vec<Hop>) {
        let mut all = Vec::new();
        let outcome = run(cfg, TARGET, net, |h| {
            all.extend_from_slice(h);
            Ok(())
        })
        .unwrap();
        (outcome, all)
    }

    #[test]
    fn stops_at_destination() {
        let mut net = FakeNet {
            dest_ttl: 7,
            silent: vec![3],
            dest_kind: ReplyKind::EchoReply,
            batches: 0,
        };
        let (outcome, hops) = collect(&config(16), &mut net);
        assert_eq!(outcome, Outcome::Reached);
        assert_eq!(hops.len(), 7);
        assert!(hops[2].replies.iter().all(Option::is_none));
        assert_eq!(
            hops.iter().map(|h| h.ttl).collect::<Vec<_>>(),
            (1..=7).collect::<Vec<_>>()
        );
        // 16 / 3 = 5 hops per batch, so 2 batches
        assert_eq!(net.batches, 2);
    }

    #[test]
    fn udp_port_unreachable_counts_as_reached() {
        let kind = ReplyKind::Unreachable(Unreachable::Port);
        let mut net = FakeNet {
            dest_ttl: 4,
            silent: vec![],
            dest_kind: kind,
            batches: 0,
        };
        let (outcome, hops) = collect(&config(1), &mut net);
        assert_eq!(outcome, Outcome::Reached);
        assert_eq!(hops.len(), 4);
        assert_eq!(net.batches, 4);
    }

    #[test]
    fn gives_up_at_max_ttl() {
        let mut net = FakeNet {
            dest_ttl: 200,
            silent: vec![],
            dest_kind: ReplyKind::EchoReply,
            batches: 0,
        };
        let (outcome, hops) = collect(&config(16), &mut net);
        assert_eq!(outcome, Outcome::NotReached);
        assert_eq!(hops.len(), 30);
    }

    #[test]
    fn host_unreachable_from_router_terminates() {
        let hop = Hop {
            ttl: 5,
            replies: vec![
                Some(Reply {
                    from: IpAddr::from([10, 0, 0, 5]),
                    rtt: Duration::ZERO,
                    kind: ReplyKind::Unreachable(Unreachable::Host),
                }),
                None,
                None,
            ],
        };
        assert!(hop.is_terminal(TARGET));
        assert!(!hop.reached(TARGET));
    }
}
