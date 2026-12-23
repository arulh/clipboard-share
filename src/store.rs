//! Paired devices and the pending pairing code.
//!
//! Everything lives in small files so the `clipshare` command can manage devices while the
//! server is running, without a control socket. The server re-reads them on every request,
//! so revoking a device takes effect immediately.
//!
//! Only SHA-256 hashes of codes and tokens are stored. Both are 256-bit random values, so a
//! plain hash is enough: there is nothing to brute-force.

use std::{
    fs::{self, File},
    io::ErrorKind,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use crate::paths;

pub const PAIRING_LIFETIME: Duration = Duration::from_secs(5 * 60);
const MAX_NAME_CHARS: usize = 40;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    pub name: String,
    token_hash: String,
    pub paired_at: u64,
    pub last_used: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct Pairing {
    code_hash: String,
    expires_at: u64,
}

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn open(dir: PathBuf) -> Result<Self> {
        paths::create_private_dir(&dir)?;
        Ok(Self { dir })
    }

    /// Start pairing and return the one-time code. Replaces any earlier unused code.
    pub fn begin_pairing(&self) -> Result<String> {
        let _lock = self.lock()?;
        let code = random_secret()?;
        self.write(
            "pairing.json",
            &Pairing {
                code_hash: hash(&code),
                expires_at: now() + PAIRING_LIFETIME.as_secs(),
            },
        )?;
        Ok(code)
    }

    /// Whether `code` could still be used to pair a device.
    pub fn is_pairing(&self, code: &str) -> Result<bool> {
        Ok(self
            .read::<Option<Pairing>>("pairing.json")?
            .is_some_and(|p| p.accepts(code)))
    }

    /// Withdraw `code`, leaving alone any newer code that has replaced it.
    pub fn cancel_pairing(&self, code: &str) -> Result<()> {
        let _lock = self.lock()?;
        if self.is_pairing(code)? {
            self.end_pairing()?;
        }
        Ok(())
    }

    /// Exchange a one-time code for a device token. `None` if the code is wrong or expired.
    pub fn redeem(&self, code: &str, name: &str) -> Result<Option<(Device, String)>> {
        let _lock = self.lock()?;
        if !self.is_pairing(code)? {
            return Ok(None);
        }
        // Spend the code first, so a failure below can never leave it reusable.
        self.end_pairing()?;

        let token = random_secret()?;
        let token_hash = hash(&token);
        let device = Device {
            // Safe to show: a prefix of the hash reveals nothing useful about the token.
            id: token_hash[..8].to_owned(),
            name: clean_name(name),
            token_hash,
            paired_at: now(),
            last_used: None,
        };
        let mut devices = self.devices()?;
        devices.push(device.clone());
        self.write("devices.json", &devices)?;
        Ok(Some((device, token)))
    }

    pub fn authenticate(&self, token: &str) -> Result<Option<Device>> {
        // Comparing hashes means response timing can't be used to guess a token.
        let token_hash = hash(token);
        Ok(self
            .devices()?
            .into_iter()
            .find(|d| d.token_hash == token_hash))
    }

    pub fn mark_used(&self, id: &str) -> Result<()> {
        let _lock = self.lock()?;
        let mut devices = self.devices()?;
        // It may have been revoked in the meantime; don't bring it back.
        if let Some(device) = devices.iter_mut().find(|d| d.id == id) {
            device.last_used = Some(now());
            self.write("devices.json", &devices)?;
        }
        Ok(())
    }

    /// Remove a device, by ID or by name if only one device has that name.
    pub fn revoke(&self, id_or_name: &str) -> Result<Device> {
        let _lock = self.lock()?;
        let mut devices = self.devices()?;
        let matches: Vec<usize> = match devices.iter().position(|d| d.id == id_or_name) {
            Some(i) => vec![i],
            None => (0..devices.len())
                .filter(|&i| devices[i].name.eq_ignore_ascii_case(id_or_name))
                .collect(),
        };
        match matches[..] {
            [i] => {
                let removed = devices.remove(i);
                self.write("devices.json", &devices)?;
                Ok(removed)
            }
            [] => bail!("no paired device called \"{id_or_name}\""),
            _ => bail!("several devices are called \"{id_or_name}\"; use the ID instead"),
        }
    }

    pub fn devices(&self) -> Result<Vec<Device>> {
        self.read("devices.json")
    }

    fn end_pairing(&self) -> Result<()> {
        fs::remove_file(self.dir.join("pairing.json")).context("removing the used pairing code")
    }

    /// Serialises read-modify-write cycles between the server and the command line.
    /// Released when the returned file is dropped.
    fn lock(&self) -> Result<File> {
        let file = File::create(self.dir.join("lock")).context("opening the lock file")?;
        file.lock().context("locking the device list")?;
        Ok(file)
    }

    /// Writes are atomic renames, so reading doesn't need the lock.
    fn read<T: DeserializeOwned + Default>(&self, name: &str) -> Result<T> {
        let path = self.dir.join(name);
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("reading {}", path.display())),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(T::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    fn write<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
        paths::write_private(&self.dir.join(name), &serde_json::to_vec_pretty(value)?)
    }
}

impl Pairing {
    fn accepts(&self, code: &str) -> bool {
        now() < self.expires_at && self.code_hash == hash(code)
    }
}

fn random_secret() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).context("getting random bytes")?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn hash(secret: &str) -> String {
    Sha256::digest(secret)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Device names come from the device, and end up in the terminal and the journal.
fn clean_name(name: &str) -> String {
    let name: String = name
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect();
    match name.trim() {
        "" => "Unnamed device".to_owned(),
        name => name.to_owned(),
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("data")).unwrap();
        (dir, store)
    }

    #[test]
    fn code_works_exactly_once() {
        let (_dir, store) = store();
        let code = store.begin_pairing().unwrap();
        let (device, token) = store.redeem(&code, "Phone").unwrap().unwrap();
        assert_eq!(store.authenticate(&token).unwrap().unwrap(), device);
        assert!(store.redeem(&code, "Other").unwrap().is_none());
        assert_eq!(store.devices().unwrap().len(), 1);
    }

    #[test]
    fn wrong_code_is_rejected_without_spending_the_real_one() {
        let (_dir, store) = store();
        assert!(store.redeem("", "Phone").unwrap().is_none());
        let code = store.begin_pairing().unwrap();
        assert!(store.redeem("nope", "Phone").unwrap().is_none());
        assert!(store.redeem(&code, "Phone").unwrap().is_some());
    }

    #[test]
    fn expired_code_is_rejected() {
        let (_dir, store) = store();
        let code = "code";
        let pairing = Pairing {
            code_hash: hash(code),
            expires_at: now() - 1,
        };
        store.write("pairing.json", &pairing).unwrap();
        assert!(store.redeem(code, "Phone").unwrap().is_none());
    }

    #[test]
    fn new_code_replaces_old_and_cancel_only_affects_its_own() {
        let (_dir, store) = store();
        let old = store.begin_pairing().unwrap();
        let new = store.begin_pairing().unwrap();
        assert!(!store.is_pairing(&old).unwrap());
        store.cancel_pairing(&old).unwrap();
        assert!(store.is_pairing(&new).unwrap());
        store.cancel_pairing(&new).unwrap();
        assert!(store.redeem(&new, "Phone").unwrap().is_none());
    }

    #[test]
    fn revoked_device_stays_revoked() {
        let (_dir, store) = store();
        let code = store.begin_pairing().unwrap();
        let (device, token) = store.redeem(&code, "Phone").unwrap().unwrap();
        store.revoke("phone").unwrap();
        store.mark_used(&device.id).unwrap();
        assert!(store.authenticate(&token).unwrap().is_none());
        assert!(store.revoke("phone").is_err());
    }

    #[test]
    fn ambiguous_name_needs_an_id() {
        let (_dir, store) = store();
        for _ in 0..2 {
            let code = store.begin_pairing().unwrap();
            store.redeem(&code, "Phone").unwrap().unwrap();
        }
        assert!(store.revoke("Phone").is_err());
        let id = store.devices().unwrap()[0].id.clone();
        assert_eq!(store.revoke(&id).unwrap().id, id);
    }

    #[test]
    fn secrets_are_not_stored_and_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, store) = store();
        let code = store.begin_pairing().unwrap();
        let pairing = fs::read_to_string(store.dir.join("pairing.json")).unwrap();
        assert!(!pairing.contains(&code));
        let (_, token) = store.redeem(&code, "Phone").unwrap().unwrap();
        let path = store.dir.join("devices.json");
        assert!(!fs::read_to_string(&path).unwrap().contains(&token));
        let mode = |p| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&store.dir), 0o700);
    }

    #[test]
    fn names_are_cleaned() {
        assert_eq!(clean_name(" My\u{1b}[31m Phone\n"), "My[31m Phone");
        assert_eq!(clean_name(" \n "), "Unnamed device");
        assert_eq!(clean_name(&"x".repeat(100)).len(), MAX_NAME_CHARS);
    }
}
