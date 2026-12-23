//! The D-Bus service that the GNOME Shell extension talks to.
//!
//! It's on the session bus, so only this user's own programs can reach it. Received text is
//! never sent over it, only its length.

use std::{path::PathBuf, sync::Mutex};

use anyhow::Result;
use qrcode::Color;
use zbus::{Connection, connection, fdo, object_server::SignalEmitter};

use crate::{
    notify::Event,
    pairing::Offer,
    store::{PAIRING_LIFETIME, Store},
};

pub const NAME: &str = "io.github.arulh.Clipshare";
pub const PATH: &str = "/io/github/arulh/Clipshare";

pub struct Service {
    store: Store,
    data_dir: PathBuf,
    port: u16,
    /// The code most recently handed out here, so that it can be withdrawn.
    code: Mutex<Option<String>>,
}

#[zbus::interface(name = "io.github.arulh.Clipshare1")]
impl Service {
    /// Returns the URL, the QR code's width and modules (1 is dark), the server and CA
    /// fingerprints, and how many seconds the code lasts.
    fn start_pairing(&self) -> fdo::Result<(String, u32, Vec<u8>, String, String, u32)> {
        let offer = Offer::new(&self.store, &self.data_dir, None, self.port).map_err(failed)?;
        let modules = offer.qr.to_colors();
        *self.code.lock().unwrap() = Some(offer.code);
        Ok((
            offer.url,
            offer.qr.width() as u32,
            modules.iter().map(|&c| (c == Color::Dark).into()).collect(),
            offer.server_fingerprint,
            offer.ca_fingerprint,
            PAIRING_LIFETIME.as_secs() as u32,
        ))
    }

    fn cancel_pairing(&self) -> fdo::Result<()> {
        match self.code.lock().unwrap().take() {
            Some(code) => self.store.cancel_pairing(&code).map_err(failed),
            None => Ok(()),
        }
    }

    /// The ID and name of each paired device.
    fn list_devices(&self) -> fdo::Result<Vec<(String, String)>> {
        let devices = self.store.devices().map_err(failed)?;
        Ok(devices.into_iter().map(|d| (d.id, d.name)).collect())
    }

    fn revoke(&self, id: &str) -> fdo::Result<()> {
        self.store.revoke(id).map(drop).map_err(failed)
    }

    #[zbus(signal)]
    async fn received(
        emitter: &SignalEmitter<'_>,
        device: &str,
        characters: u32,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn paired(emitter: &SignalEmitter<'_>, device: &str) -> zbus::Result<()>;
}

fn failed(e: anyhow::Error) -> fdo::Error {
    fdo::Error::Failed(format!("{e:#}"))
}

/// Offer the service on the session bus for as long as the connection is kept.
pub async fn start(store: Store, data_dir: PathBuf, port: u16) -> Result<Connection> {
    let service = Service {
        store,
        data_dir,
        port,
        code: Mutex::new(None),
    };
    Ok(connection::Builder::session()
        .serve_at(PATH, service)
        .name(NAME)
        .build()
        .await?)
}

pub async fn announce(connection: &Connection, event: &Event) -> zbus::Result<()> {
    let emitter = SignalEmitter::new(connection, PATH)?;
    match event {
        Event::Received { device, text } => {
            Service::received(&emitter, device, text.chars().count() as u32).await
        }
        Event::Paired { device } => Service::paired(&emitter, device).await,
    }
}
