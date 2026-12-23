//! Desktop notifications, sent straight to the notification service over D-Bus.

use std::collections::HashMap;

use tokio::sync::mpsc::UnboundedReceiver;
use zbus::{Connection, Variant};

/// Something the person at the PC should see.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    Received { device: String, text: String },
    Paired { device: String },
}

#[zbus::proxy(
    interface = "org.freedesktop.Notifications",
    default_service = "org.freedesktop.Notifications",
    default_path = "/org/freedesktop/Notifications"
)]
trait Notifications {
    #[allow(clippy::too_many_arguments)]
    fn notify(
        &self,
        app_name: &str,
        replaces_id: u32,
        app_icon: &str,
        summary: &str,
        body: &str,
        actions: &[&str],
        hints: HashMap<&str, Variant<'_>>,
        expire_timeout: i32,
    ) -> zbus::Result<u32>;

    fn close_notification(&self, id: u32) -> zbus::Result<()>;
}

/// Show a notification for each event until the sending side goes away.
pub async fn run(mut events: UnboundedReceiver<Event>, show_preview: bool) {
    let mut connection = None;
    let mut last_received = None;
    while let Some(event) = events.recv().await {
        if let Err(e) = show(&mut connection, &mut last_received, &event, show_preview).await {
            eprintln!("Couldn't show a notification: {e}");
            // Reconnect next time, in case the session bus went away.
            connection = None;
        }
    }
}

async fn show(
    connection: &mut Option<Connection>,
    last_received: &mut Option<u32>,
    event: &Event,
    show_preview: bool,
) -> zbus::Result<()> {
    // GNOME drops an app's notifications when it disconnects, so keep the connection open.
    let connection = match connection {
        Some(c) => c,
        None => connection.insert(Connection::session().await?),
    };
    let proxy = NotificationsProxy::new(connection).await?;

    // Take down the previous "clipboard updated" so they don't pile up. Closing it, rather
    // than replacing it in place, makes sure a new banner pops up every time.
    if matches!(event, Event::Received { .. })
        && let Some(id) = last_received.take()
    {
        // Fails if it was already dismissed, which is fine.
        let _ = proxy.close_notification(id).await;
    }

    let (icon, summary, body) = describe(event, show_preview);
    let hints = HashMap::from([
        ("desktop-entry", Variant::from("clipshare")),
        ("category", Variant::from("transfer.complete")),
    ]);
    let id = proxy
        .notify("Clipshare", 0, icon, summary, &body, &[], hints, -1)
        .await?;
    if matches!(event, Event::Received { .. }) {
        *last_received = Some(id);
    }
    Ok(())
}

fn describe(event: &Event, show_preview: bool) -> (&'static str, &'static str, String) {
    match event {
        Event::Received { device, text } => {
            let body = if show_preview {
                format!("{device}: {}", preview(text))
            } else {
                let count = text.chars().count();
                let s = if count == 1 { "" } else { "s" };
                format!("{count} character{s} from {device}")
            };
            ("edit-paste", "Clipboard updated", escape(&body))
        }
        Event::Paired { device } => (
            "dialog-password",
            "New device paired",
            escape(&format!(
                "{device} can now send to your clipboard. Not you? Run \"clipshare devices\"."
            )),
        ),
    }
}

fn preview(text: &str) -> String {
    const MAX: usize = 80;
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match line.char_indices().nth(MAX) {
        Some((end, _)) => format!("{}…", &line[..end]),
        None => line,
    }
}

/// Notification bodies may contain markup, so text from a device has to be escaped.
fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn received(text: &str) -> Event {
        Event::Received {
            device: "<b>Phone</b>".into(),
            text: text.into(),
        }
    }

    #[test]
    fn contents_are_hidden_unless_asked_for() {
        let (_, _, body) = describe(&received("hunter2"), false);
        assert_eq!(body, "7 characters from &lt;b&gt;Phone&lt;/b&gt;");
        let (_, _, body) = describe(&received("a\n  b & c"), true);
        assert_eq!(body, "&lt;b&gt;Phone&lt;/b&gt;: a b &amp; c");
    }

    #[test]
    fn long_previews_are_cut_on_character_boundaries() {
        assert_eq!(preview(&"é".repeat(81)), format!("{}…", "é".repeat(80)));
        assert_eq!(preview(&"é".repeat(80)), "é".repeat(80));
    }
}
