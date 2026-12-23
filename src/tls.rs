//! The server's certificates.
//!
//! clipshare has its own tiny certificate authority. Installing it on a phone gets rid of
//! browser warnings and, more importantly, lets the phone detect an impostor on the network.
//! The CA is name-constrained to `.local` and private IPv4 ranges, so even a stolen CA key
//! can't be used to impersonate a real website.

use std::{
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints, SanType,
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

use crate::{paths::write_private, store::now};

const CA_LIFETIME: Duration = Duration::days(10 * 365);
/// Apple devices reject server certificates that are valid for much longer than a year.
const SERVER_LIFETIME: Duration = Duration::days(390);
const RENEW_BEFORE: Duration = Duration::days(30);

/// What the current server certificate covers, so we know when it needs replacing.
#[derive(Serialize, Deserialize)]
struct Issued {
    name: Option<String>,
    ips: Vec<Ipv4Addr>,
    expires_at: u64,
}

impl Issued {
    fn covers(&self, name: Option<&str>, ips: &[Ipv4Addr]) -> bool {
        let renew_at = self
            .expires_at
            .saturating_sub(RENEW_BEFORE.whole_seconds() as u64);
        now() < renew_at
            && (name.is_none() || name == self.name.as_deref())
            && ips.iter().all(|ip| self.ips.contains(ip))
    }
}

pub struct Certificates {
    dir: PathBuf,
}

impl Certificates {
    /// Load the CA from `dir`, creating it on first use.
    pub fn open(dir: &Path) -> Result<Self> {
        let this = Self { dir: dir.into() };
        // The certificate is written last, so if it exists then the key does too.
        if !this.path("ca.crt").exists() {
            this.create_ca()
                .context("creating the certificate authority")?;
        }
        Ok(this)
    }

    /// Issue a new server certificate if the current one doesn't cover these addresses or is
    /// about to expire. Returns whether it changed.
    pub fn refresh(&self, name: Option<&str>, ips: &[Ipv4Addr]) -> Result<bool> {
        // Other addresses are outside the CA's name constraints.
        let ips: Vec<_> = ips.iter().copied().filter(Ipv4Addr::is_private).collect();
        let current = fs::read(self.path("server.json"))
            .ok()
            .and_then(|json| serde_json::from_slice::<Issued>(&json).ok());
        if current.is_some_and(|c| c.covers(name, &ips)) {
            return Ok(false);
        }
        self.issue(name, ips)
            .context("issuing a server certificate")?;
        Ok(true)
    }

    pub fn server_config(&self) -> Result<ServerConfig> {
        let pem = fs::read(self.path("server.pem")).context("reading server.pem")?;
        let certs = CertificateDer::pem_slice_iter(&pem).collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_slice(&pem)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }

    pub fn ca_der(&self) -> Result<CertificateDer<'static>> {
        CertificateDer::from_pem_file(self.path("ca.crt")).context("reading ca.crt")
    }

    pub fn ca_fingerprint(&self) -> Result<String> {
        Ok(fingerprint(&self.ca_der()?))
    }

    pub fn server_fingerprint(&self) -> Result<String> {
        // The server's own certificate comes first in the file, then the CA's.
        let cert =
            CertificateDer::from_pem_file(self.path("server.pem")).context("reading server.pem")?;
        Ok(fingerprint(&cert))
    }

    fn create_ca(&self) -> Result<()> {
        let mut params = CertificateParams::default();
        let host = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        params
            .distinguished_name
            .push(DnType::CommonName, format!("Clipshare on {}", host.trim()));
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.name_constraints = Some(NameConstraints {
            permitted_subtrees: vec![
                GeneralSubtree::DnsName("local".into()),
                GeneralSubtree::IpAddress(CidrSubnet::from_v4_prefix([10, 0, 0, 0], 8)),
                GeneralSubtree::IpAddress(CidrSubnet::from_v4_prefix([172, 16, 0, 0], 12)),
                GeneralSubtree::IpAddress(CidrSubnet::from_v4_prefix([192, 168, 0, 0], 16)),
            ],
            excluded_subtrees: vec![],
        });
        set_validity(&mut params, CA_LIFETIME);

        let key = KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        write_private(&self.path("ca.key"), key.serialize_pem().as_bytes())?;
        write_private(&self.path("ca.crt"), cert.pem().as_bytes())
    }

    fn issue(&self, name: Option<&str>, ips: Vec<Ipv4Addr>) -> Result<()> {
        let ca_pem = fs::read_to_string(self.path("ca.crt")).context("reading ca.crt")?;
        let ca_key = fs::read_to_string(self.path("ca.key")).context("reading ca.key")?;
        let ca = Issuer::from_ca_cert_pem(&ca_pem, KeyPair::from_pem(&ca_key)?)?;

        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "Clipshare");
        if let Some(name) = name {
            params
                .subject_alt_names
                .push(SanType::DnsName(name.try_into()?));
        }
        params
            .subject_alt_names
            .extend(ips.iter().map(|&ip| SanType::IpAddress(ip.into())));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let expires_at = set_validity(&mut params, SERVER_LIFETIME);

        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &ca)?;
        // One file, so the certificate and key can never get out of step.
        let bundle = format!("{}{}{}", cert.pem(), ca_pem, key.serialize_pem());
        write_private(&self.path("server.pem"), bundle.as_bytes())?;
        let issued = Issued {
            name: name.map(Into::into),
            ips,
            expires_at: expires_at.unix_timestamp() as u64,
        };
        write_private(&self.path("server.json"), &serde_json::to_vec(&issued)?)
    }

    fn path(&self, file: &str) -> PathBuf {
        self.dir.join(file)
    }
}

fn set_validity(params: &mut CertificateParams, lifetime: Duration) -> OffsetDateTime {
    let now = OffsetDateTime::now_utc();
    // Allow for a phone whose clock is a little behind.
    params.not_before = now - Duration::days(1);
    params.not_after = now + lifetime;
    params.not_after
}

fn fingerprint(cert: &[u8]) -> String {
    let bytes: Vec<String> = Sha256::digest(cert)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    bytes.join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 80);
    const B: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 7);

    #[test]
    fn certificate_is_only_replaced_when_needed() {
        let dir = tempfile::tempdir().unwrap();
        let certs = Certificates::open(dir.path()).unwrap();
        let ca = certs.ca_fingerprint().unwrap();

        assert!(certs.refresh(Some("pc.local"), &[A]).unwrap());
        let first = certs.server_fingerprint().unwrap();
        assert!(!certs.refresh(Some("pc.local"), &[A]).unwrap());
        // Losing the network shouldn't throw away a good certificate.
        assert!(!certs.refresh(Some("pc.local"), &[]).unwrap());
        assert_eq!(certs.server_fingerprint().unwrap(), first);

        assert!(certs.refresh(Some("pc.local"), &[A, B]).unwrap());
        assert_ne!(certs.server_fingerprint().unwrap(), first);
        certs.server_config().unwrap();

        // The CA must survive restarts, because phones have it installed.
        let reopened = Certificates::open(dir.path()).unwrap();
        assert_eq!(reopened.ca_fingerprint().unwrap(), ca);
    }

    #[test]
    fn expiring_certificate_is_renewed() {
        let mut issued = Issued {
            name: None,
            ips: vec![A],
            expires_at: now() + 40 * 86400,
        };
        assert!(issued.covers(None, &[A]));
        issued.expires_at = now() + 20 * 86400;
        assert!(!issued.covers(None, &[A]));
    }
}
