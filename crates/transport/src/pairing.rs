// SPDX-License-Identifier: Apache-2.0

//! First-time pairing with a tablet.
//!
//! The tablet shows a one-time code. Both sides prove they know it by MACing
//! the two certificate fingerprints they each saw in the TLS handshake, so a
//! machine in the middle — which terminates TLS with its own certificate and
//! therefore shows each side different fingerprints — cannot make the proofs
//! agree. The code is long (60 bits) and stretched, so a proof captured from
//! such a machine cannot be ground back into the code offline.

use crate::tls::{self, Fingerprint, Identity, Peer};
use crate::trust::TrustStore;
use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

pub const PROOF_LEN: usize = 32;
const KDF_ROUNDS: u32 = 100_000;
const KDF_SALT: &[u8] = b"moreland-pairing-v1";
/// Characters a code is made of: no 0/O or 1/I to misread.
pub const CODE_ALPHABET: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
pub const CODE_LEN: usize = 12;

/// Canonical form of what the user typed: upper case, without separators.
pub fn normalize_code(input: &str) -> Result<String> {
    let code: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(char::to_uppercase)
        .collect();
    if code.len() != CODE_LEN || !code.chars().all(|c| CODE_ALPHABET.contains(c)) {
        bail!("a pairing code is {CODE_LEN} letters and digits, e.g. K7QD-M2XF-9WHP");
    }
    Ok(code)
}

fn derive_key(code: &str) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(code.as_bytes(), KDF_SALT, KDF_ROUNDS, &mut key);
    key
}

fn mac(code: &str, label: &[u8], host: &Fingerprint, device: &Fingerprint) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(&derive_key(code)).expect("HMAC takes any key size");
    mac.update(label);
    mac.update(host);
    mac.update(device);
    mac
}

pub const HOST_LABEL: &[u8] = b"moreland-pair-host";
pub const DEVICE_LABEL: &[u8] = b"moreland-pair-device";

pub fn proof(
    code: &str,
    label: &[u8],
    host: &Fingerprint,
    device: &Fingerprint,
) -> [u8; PROOF_LEN] {
    mac(code, label, host, device)
        .finalize()
        .into_bytes()
        .into()
}

/// Constant-time check of a received proof.
pub fn verify(
    code: &str,
    label: &[u8],
    host: &Fingerprint,
    device: &Fingerprint,
    received: &[u8],
) -> bool {
    mac(code, label, host, device)
        .verify_slice(received)
        .is_ok()
}

/// Pair with the tablet at `addr` using the code on its screen, remembering it
/// in `store` under `name`. Returns the tablet's fingerprint.
pub fn pair(
    addr: SocketAddr,
    identity: &Identity,
    code: &str,
    store: &mut TrustStore,
    name: &str,
) -> Result<Fingerprint> {
    let code = normalize_code(code)?;
    let mut connected = tls::connect(addr, identity, Peer::Unverified, Duration::from_secs(10))?;
    let host = identity.fingerprint();
    let device = connected.peer;

    connected
        .stream
        .write_all(&[protocol::Role::Pairing.to_byte()])
        .context("starting the pairing exchange")?;
    connected
        .stream
        .write_all(&proof(&code, HOST_LABEL, &host, &device))
        .context("sending the pairing proof")?;
    connected.stream.flush()?;

    let mut reply = [0u8; PROOF_LEN];
    connected
        .stream
        .read_exact(&mut reply)
        .context("the tablet rejected the code (it also discards it, so read the new one)")?;
    if !verify(&code, DEVICE_LABEL, &host, &device, &reply) {
        bail!("the tablet's proof did not match; not pairing");
    }
    store.add(device, name)?;
    Ok(device)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_normalised_and_validated() {
        assert_eq!(normalize_code("k7qd-m2xf-9whp").unwrap(), "K7QDM2XF9WHP");
        assert!(normalize_code("K7QD-M2XF").is_err());
        assert!(normalize_code("K7QD-M2XF-9WH0").is_err()); // 0 is not in the alphabet
    }

    #[test]
    fn a_proof_is_bound_to_the_code_role_and_both_fingerprints() {
        let (h, d) = ([1u8; 32], [2u8; 32]);
        let p = proof("K7QDM2XF9WHP", HOST_LABEL, &h, &d);
        assert!(verify("K7QDM2XF9WHP", HOST_LABEL, &h, &d, &p));
        assert!(!verify("K7QDM2XF9WHQ", HOST_LABEL, &h, &d, &p));
        // The device's proof cannot be replayed as the host's.
        assert!(!verify("K7QDM2XF9WHP", DEVICE_LABEL, &h, &d, &p));
        // A man in the middle shows the two sides different certificates.
        assert!(!verify("K7QDM2XF9WHP", HOST_LABEL, &h, &[3u8; 32], &p));
    }
}
