//! Errors.

use std::io;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("{0}")]
    InvalidArgument(String),

    #[error("cannot resolve '{host}': {reason}")]
    Resolve { host: String, reason: String },

    #[error(
        "insufficient privileges to open a raw socket: {0}\n\
         hint: run as root (sudo) or, on Linux, grant the capability: \
         sudo setcap cap_net_raw+ep <path-to-rustyroute>"
    )]
    #[cfg_attr(windows, allow(dead_code))] // not used on windows
    Permission(#[source] io::Error),

    #[error("{context}: {source}")]
    Io {
        context: &'static str,
        #[source]
        source: io::Error,
    },

    #[error("{0}")]
    Unsupported(&'static str),
}

impl Error {
    /// io error + what we were doing.
    pub fn io(context: &'static str) -> impl FnOnce(io::Error) -> Self {
        move |source| Self::Io { context, source }
    }

    /// stdout reader went away (`rustyroute host | head`)
    pub fn is_broken_pipe(&self) -> bool {
        matches!(self, Self::Io { source, .. } if source.kind() == io::ErrorKind::BrokenPipe)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
