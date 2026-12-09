//! Semicolon-separated `ESP_IDF_SDKCONFIG_DEFAULTS` entries.
//!
//! `build.rs` includes this file, and the library includes it under `cfg(test)`
//! so the same check is what the V4 build guard uses.

/// Whether `defaults` lists `name` as its own `;`-separated entry.
pub(crate) fn contains_entry(defaults: &str, name: &str) -> bool {
    defaults.split(';').any(|entry| entry.trim() == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4_overlay_must_be_its_own_entry() {
        assert!(contains_entry(
            "sdkconfig.defaults;sdkconfig.v4",
            "sdkconfig.v4"
        ));
        assert!(contains_entry(
            "sdkconfig.defaults;sdkconfig.v4;sdkconfig.v4.console",
            "sdkconfig.v4"
        ));
        assert!(contains_entry(
            " sdkconfig.defaults ; sdkconfig.v4 ",
            "sdkconfig.v4"
        ));
    }

    #[test]
    fn console_overlay_is_not_the_v4_flash_overlay() {
        assert!(!contains_entry(
            "sdkconfig.defaults;sdkconfig.v4.console",
            "sdkconfig.v4"
        ));
        assert!(!contains_entry("sdkconfig.defaults", "sdkconfig.v4"));
        assert!(!contains_entry("", "sdkconfig.v4"));
    }
}
