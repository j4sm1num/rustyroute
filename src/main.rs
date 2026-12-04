//! rustyroute - traceroute / tracert written in Rust.

mod backend;
mod cli;
mod error;
mod output;
mod packet;
mod probe;
mod resolve;
mod trace;

use std::io::{self, Write};
use std::process::ExitCode;

use crate::cli::Config;
use crate::error::{Error, Result};
use crate::probe::PacketSize;
use crate::resolve::ReverseResolver;
use crate::trace::Outcome;

fn main() -> ExitCode {
    match Config::from_env().and_then(|cfg| run(&cfg)) {
        Ok(Outcome::Reached) => ExitCode::SUCCESS,
        Ok(Outcome::NotReached) => ExitCode::from(1),
        // whoever read the output has what they wanted, nothing to complain about
        Err(e) if e.is_broken_pipe() => ExitCode::SUCCESS,
        Err(e) => {
            // eprintln! would panic if stderr is closed
            let _ = writeln!(io::stderr(), "rustyroute: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(cfg: &Config) -> Result<Outcome> {
    let target = resolve::resolve_target(&cfg.host, cfg.family)?;
    let size = PacketSize::new(cfg.packet_len, target.is_ipv6(), cfg.method);
    let mut prober = backend::create(cfg, target, size)?;

    // header to stderr like in traceroute. if stderr is closed, just go on
    let _ = output::header(
        &mut io::stderr().lock(),
        &cfg.host,
        target,
        cfg.max_ttl,
        size.total,
    );

    let mut names = ReverseResolver::default();
    let mut stdout = io::stdout().lock();

    trace::run(cfg, target, prober.as_mut(), |hops| {
        if !cfg.numeric {
            names.prefetch(
                hops.iter()
                    .flat_map(|h| h.replies.iter().flatten().map(|r| r.from)),
            );
        }
        for hop in hops {
            let line = output::format_hop(hop, |ip| names.get(ip));
            writeln!(stdout, "{line}").map_err(Error::io("write failed"))?;
        }
        stdout.flush().map_err(Error::io("write failed"))
    })
}
