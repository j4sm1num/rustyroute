//! OS specific code for sending probes.

use std::net::IpAddr;

use crate::cli::Config;
use crate::error::Result;
use crate::probe::{PacketSize, Prober};

#[cfg(not(any(unix, windows)))]
compile_error!("rustyroute supports Unix and Windows only");

#[cfg(unix)]
mod privs;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

/// Prober for current OS.
pub fn create(cfg: &Config, target: IpAddr, size: PacketSize) -> Result<Box<dyn Prober>> {
    #[cfg(unix)]
    {
        Ok(Box::new(unix::UnixProber::new(cfg, target, size)?))
    }
    #[cfg(windows)]
    {
        Ok(Box::new(windows::WindowsProber::new(cfg, target, size)?))
    }
}
