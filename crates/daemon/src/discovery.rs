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
}

impl Discovery {
    pub fn start() -> Result<Self> {
        let daemon = ServiceDaemon::new().context("starting mDNS")?;
        let events = daemon
            .browse(protocol::MDNS_SERVICE)
            .context("browsing for tablets")?;
        let found: Arc<Mutex<HashMap<String, Found>>> = Arc::default();
        let shared = Arc::clone(&found);
        std::thread::Builder::new()
            .name("moreland-mdns".into())
            .spawn(move || {
                // The channel closes when the daemon is dropped.
                while let Ok(event) = events.recv() {
                    match event {
                        ServiceEvent::ServiceResolved(service) => {
                            // Prefer IPv4: it is what the app listens on and
                            // link-local IPv6 needs a scope to connect.
                            let ip = service
                                .get_addresses()
                                .iter()
                                .map(|a| a.to_ip_addr())
                                .min_by_key(|ip| matches!(ip, IpAddr::V6(_)));
                            let Some(ip) = ip else { continue };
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
                        }
                        ServiceEvent::ServiceRemoved(_, fullname) => {
                            shared.lock().unwrap().remove(&fullname);
                        }
                        _ => {}
                    }
                }
            })
            .context("starting the mDNS listener thread")?;
        Ok(Self { daemon, found })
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
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

impl Drop for Discovery {
    fn drop(&mut self) {
        let _ = self.daemon.shutdown();
    }
}
