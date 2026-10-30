// SPDX-License-Identifier: Apache-2.0

//! The tablets this host has been paired with.

use crate::tls::{fingerprint_hex, parse_fingerprint, Fingerprint};
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// One `<sha256 hex> <name>` line per paired device, in `<dir>/devices`.
pub struct TrustStore {
    path: PathBuf,
    entries: Vec<(Fingerprint, String)>,
}

impl TrustStore {
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join("devices");
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let entries = text
            .lines()
            .filter_map(|line| {
                let (fp, name) = line.split_once(' ').unwrap_or((line, ""));
                Some((parse_fingerprint(fp)?, name.trim().to_string()))
            })
            .collect();
        Ok(Self { path, entries })
    }

    pub fn contains(&self, fp: &Fingerprint) -> bool {
        self.entries.iter().any(|(known, _)| known == fp)
    }

    pub fn entries(&self) -> &[(Fingerprint, String)] {
        &self.entries
    }

    /// Trust `fp`, replacing the name if it was already known.
    pub fn add(&mut self, fp: Fingerprint, name: &str) -> Result<()> {
        self.entries.retain(|(known, _)| *known != fp);
        // A newline in a name would forge a second entry.
        let name: String = name.chars().filter(|c| !c.is_control()).collect();
        self.entries.push((fp, name));
        self.save()
    }

    pub fn remove(&mut self, fp: &Fingerprint) -> Result<bool> {
        let before = self.entries.len();
        self.entries.retain(|(known, _)| known != fp);
        let removed = self.entries.len() != before;
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    fn save(&self) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("creating {}", dir.display()))?;
        }
        let text: String = self
            .entries
            .iter()
            .map(|(fp, name)| format!("{} {}\n", fingerprint_hex(fp), name))
            .collect();
        // Write beside it and rename, so a crash never leaves half a list.
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, &self.path)
            .with_context(|| format!("replacing {}", self.path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_persist_and_names_cannot_forge_lines() {
        let dir = std::env::temp_dir().join(format!("moreland-trust-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = TrustStore::load(&dir).unwrap();
        assert!(!store.contains(&[1; 32]));
        store
            .add([1; 32], &format!("pad\n{} evil", fingerprint_hex(&[2; 32])))
            .unwrap();
        let again = TrustStore::load(&dir).unwrap();
        assert!(again.contains(&[1; 32]));
        assert!(!again.contains(&[2; 32]));
        let mut again = again;
        assert!(again.remove(&[1; 32]).unwrap());
        assert!(!TrustStore::load(&dir).unwrap().contains(&[1; 32]));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
