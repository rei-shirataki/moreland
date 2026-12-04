// SPDX-License-Identifier: Apache-2.0

//! Mutually authenticated TLS to a tablet over Wi-Fi, with pinned certificates.
//!
//! Neither side has a certificate authority. Each holds a self-signed
//! certificate and trusts exactly the certificates it was paired with, by
//! SHA-256 over the DER encoding. `pairing` is how the first exchange of those
//! fingerprints is made safe against a machine in the middle.

use anyhow::{bail, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerifier};
use rustls::crypto::{ring as provider, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use sha2::{Digest, Sha256};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub type Fingerprint = [u8; 32];
pub type TlsStream = StreamOwned<ClientConnection, TcpStream>;

/// The name presented in the handshake. Nothing checks it: identity is the
/// pinned fingerprint, so any fixed value works.
const SERVER_NAME: &str = "moreland-device";

pub fn fingerprint(cert: &CertificateDer<'_>) -> Fingerprint {
    Sha256::digest(cert.as_ref()).into()
}

pub fn fingerprint_hex(fp: &Fingerprint) -> String {
    fp.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn parse_fingerprint(hex: &str) -> Option<Fingerprint> {
    let hex = hex.trim();
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// This machine's long-lived certificate and key.
pub struct Identity {
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

impl Identity {
    /// Directory holding the identity and the paired-device list.
    pub fn default_dir() -> Result<PathBuf> {
        let base = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            Some(dir) => PathBuf::from(dir),
            None => {
                PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?).join(".config")
            }
        };
        Ok(base.join("moreland"))
    }

    /// Load the identity from `dir`, creating it on first use.
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        let cert_path = dir.join("host.crt");
        let key_path = dir.join("host.key");
        if let (Ok(cert), Ok(key)) = (std::fs::read(&cert_path), std::fs::read(&key_path)) {
            return Ok(Self {
                cert: CertificateDer::from(cert),
                key: PrivatePkcs8KeyDer::from(key),
            });
        }

        let generated = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_string()])
            .context("generating the host certificate")?;
        let cert = generated.cert.der().to_vec();
        let key = generated.key_pair.serialize_der();

        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        write_private(&key_path, &key)?;
        std::fs::write(&cert_path, &cert)
            .with_context(|| format!("writing {}", cert_path.display()))?;
        Ok(Self {
            cert: CertificateDer::from(cert),
            key: PrivatePkcs8KeyDer::from(key),
        })
    }

    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint(&self.cert)
    }
}

/// Create `path` readable by its owner only, before any secret reaches it.
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(data)
        .with_context(|| format!("writing {}", path.display()))
}

/// Whose certificate a connection will accept.
#[derive(Debug, Clone, Copy)]
pub enum Peer {
    /// Only this fingerprint: every ordinary connection.
    Pinned(Fingerprint),
    /// Any certificate, to be read back from the finished handshake. Only for
    /// pairing, which authenticates the certificate itself afterwards.
    Unverified,
}

#[derive(Debug)]
struct PinVerifier {
    peer: Peer,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        match self.peer {
            Peer::Unverified => Ok(rustls::client::danger::ServerCertVerified::assertion()),
            Peer::Pinned(want) if fingerprint(end_entity) == want => {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            Peer::Pinned(_) => Err(rustls::Error::General(
                "device certificate does not match the paired one".into(),
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// An established, authenticated TLS connection and the peer it reached.
pub struct Connected {
    pub stream: TlsStream,
    pub peer: Fingerprint,
}

/// Connect to a tablet and finish the handshake.
///
/// With [`Peer::Pinned`] this fails unless the tablet presents exactly the
/// paired certificate. The tablet in turn demands this host's certificate, so
/// an unpaired machine on the same network cannot drive the display.
pub fn connect(
    addr: SocketAddr,
    identity: &Identity,
    peer: Peer,
    timeout: Duration,
) -> Result<Connected> {
    let provider = Arc::new(provider::default_provider());
    let config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("selecting TLS versions")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinVerifier { peer, provider }))
        .with_client_auth_cert(vec![identity.cert.clone()], identity.key.clone_key().into())
        .context("loading the host certificate")?;

    let mut tcp = TcpStream::connect_timeout(&addr, timeout)
        .with_context(|| format!("connecting to {addr}"))?;
    tcp.set_nodelay(true)
        .context("disabling Nagle on the TLS socket")?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;

    let name = ServerName::try_from(SERVER_NAME).expect("constant is a valid DNS name");
    let mut conn =
        ClientConnection::new(Arc::new(config), name).context("starting the TLS client")?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp)
            .context("TLS handshake with the device")?;
    }
    let Some(cert) = conn.peer_certificates().and_then(|certs| certs.first()) else {
        bail!("the device presented no certificate");
    };
    let peer = fingerprint(cert);
    Ok(Connected {
        stream: StreamOwned::new(conn, tcp),
        peer,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::server::WebPkiClientVerifier;
    use rustls::{RootCertStore, ServerConfig, ServerConnection};
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("moreland-tls-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// A tablet stand-in: serves one connection, requiring `expected_client`.
    fn serve_once(device: &Identity, expected_client: Fingerprint) -> SocketAddr {
        let provider = Arc::new(provider::default_provider());
        let mut roots = RootCertStore::empty();
        // The client certificate is self-signed, so it is its own root.
        let client_cert = CLIENT_CERT.with(|c| c.borrow().clone());
        roots.add(client_cert).unwrap();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .unwrap();
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![device.cert.clone()], device.key.clone_key().into())
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _ = expected_client;
        std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut conn = ServerConnection::new(Arc::new(config)).unwrap();
            while conn.is_handshaking() {
                if conn.complete_io(&mut tcp).is_err() {
                    return;
                }
            }
            let mut tls = StreamOwned::new(conn, tcp);
            let mut byte = [0u8; 1];
            if tls.read_exact(&mut byte).is_ok() {
                let _ = tls.write_all(&byte);
                let _ = tls.flush();
            }
        });
        addr
    }

    thread_local! {
        static CLIENT_CERT: std::cell::RefCell<CertificateDer<'static>> =
            std::cell::RefCell::new(CertificateDer::from(Vec::new()));
    }

    #[test]
    fn identity_is_created_once_and_reloaded() {
        let dir = temp_dir("identity");
        let first = Identity::load_or_create(&dir).unwrap();
        let again = Identity::load_or_create(&dir).unwrap();
        assert_eq!(first.fingerprint(), again.fingerprint());
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("host.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o077,
            0,
            "private key must not be group/world readable"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fingerprints_round_trip_through_hex() {
        let fp = [0xab; 32];
        assert_eq!(parse_fingerprint(&fingerprint_hex(&fp)), Some(fp));
        assert_eq!(parse_fingerprint("zz"), None);
        assert_eq!(parse_fingerprint(&"g".repeat(64)), None);
    }

    #[test]
    fn connects_to_the_pinned_device_only() {
        let host = Identity::load_or_create(&temp_dir("host")).unwrap();
        let device = Identity::load_or_create(&temp_dir("device")).unwrap();
        CLIENT_CERT.with(|c| *c.borrow_mut() = host.cert.clone());

        // The right pin connects and carries data both ways.
        let addr = serve_once(&device, host.fingerprint());
        let mut ok = connect(
            addr,
            &host,
            Peer::Pinned(device.fingerprint()),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(ok.peer, device.fingerprint());
        ok.stream.write_all(&[7]).unwrap();
        ok.stream.flush().unwrap();
        let mut echoed = [0u8; 1];
        ok.stream.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, [7]);

        // A different pin is refused.
        let addr = serve_once(&device, host.fingerprint());
        assert!(connect(addr, &host, Peer::Pinned([0; 32]), Duration::from_secs(5)).is_err());

        // Unverified mode reports who it reached instead.
        let addr = serve_once(&device, host.fingerprint());
        let seen = connect(addr, &host, Peer::Unverified, Duration::from_secs(5)).unwrap();
        assert_eq!(seen.peer, device.fingerprint());
    }
}
