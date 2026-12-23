//! What a person needs to see to pair a device, shared by the command line and D-Bus.

use std::path::Path;

use anyhow::{Context, Result, anyhow};
use qrcode::{EcLevel, QrCode};

use crate::{net, store::Store, tls::Certificates};

pub struct Offer {
    pub code: String,
    pub url: String,
    pub qr: QrCode,
    pub server_fingerprint: String,
    pub ca_fingerprint: String,
}

impl Offer {
    /// Create a one-time code. `host` overrides the detected address.
    pub fn new(store: &Store, data_dir: &Path, host: Option<String>, port: u16) -> Result<Self> {
        let host = match host {
            Some(host) => host,
            None => net::primary_ip(&net::lans()?)
                .context("this PC isn't connected to a local network")?
                .to_string(),
        };
        let certs = Certificates::open(data_dir)?;
        let server_fingerprint = certs.server_fingerprint()?;
        let ca_fingerprint = certs.ca_fingerprint()?;
        let code = store.begin_pairing()?;

        // The code goes after the "#" because browsers never send that part over the network.
        // The page reads it and sends it itself, once the connection is encrypted.
        let url = format!("https://{host}:{port}/#pair={code}");
        let qr = QrCode::with_error_correction_level(&url, EcLevel::L)
            .map_err(|e| anyhow!("making the QR code: {e}"))?;
        Ok(Self {
            code,
            url,
            qr,
            server_fingerprint,
            ca_fingerprint,
        })
    }
}
