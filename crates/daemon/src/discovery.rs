// SPDX-License-Identifier: Apache-2.0

//! Finding tablets on the local network.
//!
//! The app advertises `_moreland._tcp` over mDNS with its certificate
//! fingerprint (`fp`) and, while it is showing a pairing code, `pairing=1`.
//! The fingerprint is public; it only tells the host *which* paired tablet it
//! has found, and the TLS handshake still has to present that certificate.

use anyhow::{Context, Result};
use mdns_sd::{ServiceDaemon, ServiceEvent};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use transport::tls::{parse_fingerprint, Fingerprint};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The advertised instance name, e.g. the tablet's model.
    pub name: String,
    pub addr: SocketAddr,
    pub fingerprint: Option<Fingerprint>,
    /// The app is waiting for a pairing code.
    pub pairing: bool,
}

pub struct Discovery {
    daemon: ServiceDaemon,
    found: Arc<Mutex<HashMap<String, Found>>>,
    /// Bumped whenever a service is resolved or removed so the main loop can
    /// wake up immediately instead of waiting out a backoff or poll interval.
    revision: Arc<AtomicU64>,
}

/// Pick the best connectable IP from an mDNS resolution.
///
/// Prefers IPv4 (what the Android app listens on and what needs no scope ID).
/// Link-local IPv6 (`fe80::/10`) is skipped because `to_ip_addr` strips the
/// interface scope ID, so connecting to it always fails or times out.
fn select_ip(ips: impl IntoIterator<Item = IpAddr>) -> Option<IpAddr> {
    let mut usable: Vec<IpAddr> = ips
        .into_iter()
        .filter(|ip| {
            if ip.is_loopback() || ip.is_unspecified() {
                return false;
            }
            match ip {
                IpAddr::V4(_) => true,
                IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) != 0xfe80,
            }
        })
        .collect();
    usable.sort_by_key(|ip| match ip {
        IpAddr::V4(v4) => (0u8, IpAddr::V4(*v4)),
        IpAddr::V6(v6) => (1u8, IpAddr::V6(*v6)),
    });
    usable.into_iter().next()
}

impl Discovery {
    pub fn start() -> Result<Self> {
        let daemon = ServiceDaemon::new().context("starting mDNS")?;
        let events = daemon
            .browse(protocol::MDNS_SERVICE)
            .context("browsing for tablets")?;
        let found: Arc<Mutex<HashMap<String, Found>>> = Arc::default();
        let revision = Arc::new(AtomicU64::new(0));
        let shared = Arc::clone(&found);
        let shared_rev = Arc::clone(&revision);
        std::thread::Builder::new()
            .name("moreland-mdns".into())
            .spawn(move || {
                // The channel closes when the daemon is dropped.
                while let Ok(event) = events.recv() {
                    match event {
                        ServiceEvent::ServiceResolved(service) => {
                            let Some(ip) =
                                select_ip(service.get_addresses().iter().map(|a| a.to_ip_addr()))
                            else {
                                continue;
                            };
                            let name = service
                                .get_fullname()
                                .split("._moreland")
                                .next()
                                .unwrap_or_default()
                                .to_string();
                            let entry = Found {
                                name,
                                addr: SocketAddr::new(ip, service.get_port()),
                                fingerprint: service
                                    .get_property_val_str("fp")
                                    .and_then(parse_fingerprint),
                                pairing: service.get_property_val_str("pairing") == Some("1"),
                            };
                            shared
                                .lock()
                                .unwrap()
                                .insert(service.get_fullname().to_string(), entry);
                            shared_rev.fetch_add(1, Ordering::Relaxed);
                        }
                        ServiceEvent::ServiceRemoved(_, fullname)
                            if shared.lock().unwrap().remove(&fullname).is_some() =>
                        {
                            shared_rev.fetch_add(1, Ordering::Relaxed);
                        }
                        _ => {}
                    }
                }
            })
            .context("starting the mDNS listener thread")?;
        Ok(Self {
            daemon,
            found,
            revision,
        })
    }

    /// Monotonic counter bumped on every mDNS service resolution or removal.
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self) -> Vec<Found> {
        let mut all: Vec<Found> = self.found.lock().unwrap().values().cloned().collect();
        all.sort_by(|a, b| a.name.cmp(&b.name));
        all
    }

    /// Wait up to `timeout` for a tablet that is showing a pairing code.
    pub fn wait_for_pairing(&self, timeout: Duration) -> Option<Found> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(found) = self.snapshot().into_iter().find(|f| f.pairing) {
                return Some(found);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for Discovery {
    fn drop(&mut self) {
        let _ = self.daemon.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn select_ip_prefers_ipv4_and_skips_link_local_ipv6() {
        let link_local = IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap());
        let global_v6 = IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap());
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);

        assert_eq!(select_ip([link_local]), None);
        assert_eq!(select_ip([loopback, link_local]), None);
        assert_eq!(select_ip([link_local, global_v6]), Some(global_v6));
        assert_eq!(select_ip([global_v6, link_local, v4]), Some(v4));
    }
}
