//! Composer settings of the desktop app.

use serde::{Deserialize, Serialize};

/// Composer settings, nested under `[composer]` in config.toml.
///
/// Defaults: `send_with_enter` is `true`: Enter sends and Shift+Enter inserts a newline. When
/// `false`, Shift+Enter sends and Enter inserts a newline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ComposerConfig {
    pub send_with_enter: bool,
}

impl Default for ComposerConfig {
    fn default() -> Self {
        Self {
            send_with_enter: true,
        }
    }
}

impl ComposerConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[cfg(test)]
mod tests {
    use crate::config::Config;

    #[test]
    fn the_switch_round_trips_and_a_default_table_is_not_written() {
        let off = toml::from_str::<Config>("[composer]\nsend_with_enter = false\n").unwrap();
        assert!(!off.composer.send_with_enter);
        assert!(
            toml::to_string(&off)
                .unwrap()
                .contains("send_with_enter = false")
        );
        assert!(
            !toml::to_string(&Config::default())
                .unwrap()
                .contains("composer")
        );
    }
}
