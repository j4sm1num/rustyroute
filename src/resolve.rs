//! DNS: resolving the target and reverse lookups for hops.

use std::collections::HashMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::thread;

use crate::cli::Family;
use crate::error::{Error, Result};

/// Gets ip address for host (ip or domain name).
pub fn resolve_target(host: &str, family: Family) -> Result<IpAddr> {
    let matches = |ip: &IpAddr| match family {
        Family::Any => true,
        Family::V4 => ip.is_ipv4(),
        Family::V6 => ip.is_ipv6(),
    };
    let err = |reason: &str| Error::Resolve {
        host: host.to_owned(),
        reason: reason.to_owned(),
    };

    if let Ok(ip) = host.parse::<IpAddr>() {
        return if matches(&ip) {
            Ok(ip)
        } else {
            Err(err("address family mismatch"))
        };
    }
    let addrs = (host, 0)
        .to_socket_addrs()
        .map_err(|e| err(&e.to_string()))?;
    let mut candidates = addrs.map(|a| a.ip()).filter(matches);
    let first = candidates
        .next()
        .ok_or_else(|| err("no address of the requested family"))?;
    // prefer ipv4 if -4/-6 not set
    if family == Family::Any && first.is_ipv6() {
        if let Some(v4) = candidates.find(IpAddr::is_ipv4) {
            return Ok(v4);
        }
    }
    Ok(first)
}

/// Cache for reverse dns. Names are cleaned because PTR records can
/// contain anything (e.g. terminal escape codes).
#[derive(Debug, Default)]
pub struct ReverseResolver {
    cache: HashMap<IpAddr, Option<String>>,
}

impl ReverseResolver {
    /// Lookup new addresses in parallel.
    pub fn prefetch(&mut self, addrs: impl IntoIterator<Item = IpAddr>) {
        let mut todo: Vec<IpAddr> = addrs
            .into_iter()
            .filter(|a| !self.cache.contains_key(a))
            .collect();
        todo.sort_unstable();
        todo.dedup();
        if todo.is_empty() {
            return;
        }
        let results: Vec<(IpAddr, Option<String>)> = thread::scope(|s| {
            let handles: Vec<_> = todo
                .iter()
                .map(|&ip| s.spawn(move || (ip, lookup(ip))))
                .collect();
            handles
                .into_iter()
                .zip(&todo)
                .map(|(h, &ip)| h.join().unwrap_or((ip, None)))
                .collect()
        });
        self.cache.extend(results);
    }

    /// Name from cache, if there is one.
    pub fn get(&self, ip: IpAddr) -> Option<&str> {
        self.cache.get(&ip)?.as_deref()
    }
}

fn lookup(ip: IpAddr) -> Option<String> {
    let name = dns_lookup::lookup_addr(&ip).ok()?;
    // no PTR record -> getnameinfo just returns the ip
    if name.parse::<IpAddr>().is_ok() {
        return None;
    }
    sanitize_hostname(&name)
}

/// Leave only chars allowed in hostnames.
fn sanitize_hostname(name: &str) -> Option<String> {
    let clean: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(253)
        .collect();
    (!clean.is_empty()).then_some(clean)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_addresses_respect_family() {
        assert_eq!(
            resolve_target("192.0.2.1", Family::Any).unwrap(),
            IpAddr::from([192, 0, 2, 1])
        );
        assert!(resolve_target("192.0.2.1", Family::V6).is_err());
        assert!(resolve_target("::1", Family::V6).unwrap().is_ipv6());
    }

    #[test]
    fn sanitizes_hostile_ptr_names() {
        assert_eq!(
            sanitize_hostname("evil\x1b[2J.example.com").as_deref(),
            Some("evil2J.example.com")
        );
        assert_eq!(sanitize_hostname("\x07\x1b"), None);
        assert_eq!(
            sanitize_hostname("ok-host_1.example").as_deref(),
            Some("ok-host_1.example")
        );
    }
}
