//! Desktop window geometry and pane layout settings.

use serde::{Deserialize, Serialize};

const DEFAULT_WIDTH: f32 = 1200.0;
const DEFAULT_HEIGHT: f32 = 800.0;
const DEFAULT_SIDEBAR_WIDTH: f32 = 260.0;

/// Window geometry and pane layout, nested under `[window]` in config.toml. All sizes are
/// logical pixels. Every key is optional; the desktop app rewrites the table as the user moves,
/// resizes and collapses things.
///
/// Defaults: `width` 1200, `height` 800, no saved position (the window manager or the app
/// centres the window), `sidebar_width` 260, the sidebar expanded, no `last_session` (the id of
/// the session open when the app last ran; the app reopens it on launch), and no
/// `dismissed_release`. Any other key is ignored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowConfig {
    pub width: f32,
    pub height: f32,
    pub x: Option<f32>,
    pub y: Option<f32>,
    pub sidebar_width: f32,
    pub sidebar_collapsed: bool,
    pub last_session: Option<String>,
    /// The release hidden with Skip this version in the desktop update popover.
    pub dismissed_release: Option<String>,
}

impl Default for WindowConfig {
    fn default() -> Self {
        Self {
            width: DEFAULT_WIDTH,
            height: DEFAULT_HEIGHT,
            x: None,
            y: None,
            sidebar_width: DEFAULT_SIDEBAR_WIDTH,
            sidebar_collapsed: false,
            last_session: None,
            dismissed_release: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_keys_take_the_documented_defaults() {
        let parsed: WindowConfig = toml::from_str("width = 900.0").unwrap();
        assert_eq!(
            parsed,
            WindowConfig {
                width: 900.0,
                ..WindowConfig::default()
            }
        );
        assert_eq!(parsed.height, 800.0);
        assert_eq!(parsed.sidebar_width, 260.0);
        assert!(!parsed.sidebar_collapsed);
        assert_eq!((parsed.x, parsed.y), (None, None));
        assert_eq!(parsed.last_session, None);
    }
}
