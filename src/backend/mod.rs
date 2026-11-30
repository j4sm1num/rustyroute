//! OS specific code for sending probes.

use std::net::IpAddr;

use crate::cli::Config;
use crate::error::Result;
use crate::probe::{PacketSize, Prober};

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
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (cfg, target, size);
        Err(crate::error::Error::Unsupported("unsupported platform"))
    }
}
