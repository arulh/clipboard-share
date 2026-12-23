use std::{
    collections::HashSet,
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use clipshare::{
    clipboard::SystemClipboard,
    config::Config,
    net, notify, paths,
    server::{self, App, SharedTls},
    store::{PAIRING_LIFETIME, Store, now},
    tls::Certificates,
};
use qrcode::{EcLevel, QrCode, render::unicode::Dense1x2};
use tokio::{
    net::TcpListener,
    sync::mpsc,
    time::{Instant, sleep},
};

/// Send text from your phone to this PC's clipboard.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server (normally started for you by systemd)
    Serve,
    /// Show a QR code that authorizes one new device
    Pair {
        /// Address to put in the QR code, if the detected one is wrong
        #[arg(long)]
        host: Option<String>,
    },
    /// List authorized devices
    Devices,
    /// Remove a device's access, effective immediately
    Revoke {
        /// The device's ID or name, as shown by `clipshare devices`
        device: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let command = Cli::parse().command;
    let config = Config::load(&paths::config_file()?)?;
    let store = Store::open(paths::data_dir()?)?;
    match command {
        Command::Serve => serve(config, store).await,
        Command::Pair { host } => pair(config, store, host).await,
        Command::Devices => devices(&store),
        Command::Revoke { device } => {
            let device = store.revoke(&device)?;
            println!("\"{}\" can no longer send to this PC.", device.name);
            Ok(())
        }
    }
}

async fn serve(config: Config, store: Store) -> Result<()> {
    let certs = Certificates::open(&paths::data_dir()?)?;
    refresh(&certs)?;
    let tls: SharedTls = Arc::new(RwLock::new(Arc::new(certs.server_config()?)));

    // IPv4 only: this machine's IPv6 address may be reachable from the internet.
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, config.port))
        .await
        .with_context(|| format!("listening on port {}", config.port))?;
    println!("Listening on port {}", config.port);

    let (events, receiver) = mpsc::unbounded_channel();
    tokio::spawn(notify::run(receiver, config.show_preview));
    let app = App {
        store,
        clipboard: Box::new(SystemClipboard::default()),
        events,
        ca_der: certs.ca_der()?.to_vec(),
    };
    tokio::spawn(keep_certificate_current(certs, tls.clone()));
    server::serve(listener, tls, app).await;
    Ok(())
}

/// The certificate names this PC's addresses, so it has to follow them when they change.
async fn keep_certificate_current(certs: Certificates, tls: SharedTls) {
    loop {
        sleep(Duration::from_secs(30)).await;
        let update = || -> Result<()> {
            if refresh(&certs)? {
                let config = Arc::new(certs.server_config()?);
                *tls.write().unwrap_or_else(PoisonError::into_inner) = config;
                println!("Issued a new certificate for this network");
            }
            Ok(())
        };
        if let Err(e) = update() {
            eprintln!("Couldn't update the certificate: {e:#}");
        }
    }
}

fn refresh(certs: &Certificates) -> Result<bool> {
    let ips: Vec<_> = net::lans()?.iter().map(|lan| lan.ip).collect();
    certs.refresh(net::mdns_name().as_deref(), &ips)
}

async fn pair(config: Config, store: Store, host: Option<String>) -> Result<()> {
    let port = config.port;
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    if TcpStream::connect_timeout(&local, Duration::from_secs(1)).is_err() {
        bail!(
            "the clipshare server isn't running.\n\
             Start it with: systemctl --user start clipshare"
        );
    }
    let host = match host {
        Some(host) => host,
        None => net::primary_ip(&net::lans()?)
            .context("this PC isn't connected to a local network")?
            .to_string(),
    };
    let certs = Certificates::open(&paths::data_dir()?)?;
    let known: HashSet<String> = store.devices()?.into_iter().map(|d| d.id).collect();
    let code = store.begin_pairing()?;

    // The code goes after the "#" because browsers never send that part over the network.
    // The page reads it and sends it itself, once the connection is encrypted.
    let url = format!("https://{host}:{port}/#pair={code}");
    println!("Scan this with your phone's camera:\n\n{}", qr_code(&url)?);
    println!("Or open: {url}\n");
    println!(
        "The first time, your browser will warn that it doesn't know this PC. Before you\n\
         continue, check that the certificate's SHA-256 fingerprint is:\n\n  {}\n\n\
         To get rid of the warning, install the certificate linked from the page. Its\n\
         SHA-256 fingerprint is:\n\n  {}\n",
        wrap(&certs.server_fingerprint()?),
        wrap(&certs.ca_fingerprint()?),
    );
    println!(
        "Waiting for a device. The code works once and expires in {} minutes. Ctrl+C cancels.",
        PAIRING_LIFETIME.as_secs() / 60
    );

    let outcome = tokio::select! {
        result = wait_until_used(&store, &code) => result,
        _ = tokio::signal::ctrl_c() => {
            store.cancel_pairing(&code)?;
            println!("\nCancelled.");
            return Ok(());
        }
    };
    outcome?;
    match store.devices()?.iter().find(|d| !known.contains(&d.id)) {
        Some(device) => {
            println!("\nPaired \"{}\". It can now send to this PC.", device.name);
            Ok(())
        }
        None => bail!("no device was paired: the code expired or was replaced by a newer one"),
    }
}

/// Always black on white, whatever the terminal's theme, so that cameras can read it.
fn qr_code(text: &str) -> Result<String> {
    let code = QrCode::with_error_correction_level(text, EcLevel::L)
        .map_err(|e| anyhow!("making the QR code: {e}"))?;
    let drawing = code.render::<Dense1x2>().build();
    Ok(drawing
        .lines()
        .map(|line| format!("\x1b[38;5;16;48;5;231m{line}\x1b[0m\n"))
        .collect())
}

async fn wait_until_used(store: &Store, code: &str) -> Result<()> {
    let deadline = Instant::now() + PAIRING_LIFETIME;
    while Instant::now() < deadline && store.is_pairing(code)? {
        sleep(Duration::from_millis(500)).await;
    }
    Ok(())
}

/// Split a fingerprint over two lines, which is easier to compare on a phone.
fn wrap(fingerprint: &str) -> String {
    let (first, second) = fingerprint.split_at(fingerprint.len().div_ceil(2));
    format!("{first}\n  {second}")
}

fn devices(store: &Store) -> Result<()> {
    let devices = store.devices()?;
    if devices.is_empty() {
        println!("No devices are paired. Add one with: clipshare pair");
        return Ok(());
    }
    println!("{:<10}{:<14}{:<14}NAME", "ID", "PAIRED", "LAST SENT");
    for d in devices {
        let last_used = d.last_used.map_or("never".into(), ago);
        println!(
            "{:<10}{:<14}{:<14}{}",
            d.id,
            ago(d.paired_at),
            last_used,
            d.name
        );
    }
    Ok(())
}

fn ago(timestamp: u64) -> String {
    match now().saturating_sub(timestamp) {
        s if s < 60 => "just now".into(),
        s if s < 3600 => format!("{}m ago", s / 60),
        s if s < 86400 => format!("{}h ago", s / 3600),
        s => format!("{}d ago", s / 86400),
    }
}
