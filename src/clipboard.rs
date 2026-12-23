use std::sync::{Mutex, PoisonError};

use anyhow::{Context, Result};

pub trait Clipboard: Send + Sync {
    fn set(&self, text: String) -> Result<()>;
}

/// The desktop's clipboard.
///
/// On GNOME this goes through XWayland, which GNOME keeps in sync with the Wayland clipboard.
/// That's deliberate: Wayland itself only lets the focused window set the clipboard, which a
/// background service never is. Desktops that offer a data-control protocol use that instead.
#[derive(Default)]
pub struct SystemClipboard {
    // Kept open because the owner of the clipboard has to be around to serve pastes.
    handle: Mutex<Option<arboard::Clipboard>>,
}

impl Clipboard for SystemClipboard {
    fn set(&self, text: String) -> Result<()> {
        let mut handle = self.handle.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(clipboard) = handle.as_mut()
            && clipboard.set_text(text.as_str()).is_ok()
        {
            return Ok(());
        }
        // First use, or the display server restarted and the old connection is dead. The old
        // handle has to go first, because arboard shares one connection between live handles.
        *handle = None;
        let mut clipboard = arboard::Clipboard::new().context("connecting to the clipboard")?;
        clipboard.set_text(text).context("setting the clipboard")?;
        *handle = Some(clipboard);
        Ok(())
    }
}
