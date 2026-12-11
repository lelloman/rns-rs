use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[path = "src/sdkconfig_list.rs"]
mod sdkconfig_list;

const MAX_CONTROL_IDENTITIES: usize = 3;

/// The RNode firmware protocol level the bridge implements, reported in
/// reply to CMD_FW_VERSION; this crate's own version is in CMD_FW_DETAIL.
/// 1.52 is the oldest level upstream's RNodeInterface accepts. The bridge
/// meets what hosts rely on at that level: detection, configuration echoes,
/// staying up until LEAVE, listen before talk, enforced airtime limits,
/// per-packet RSSI/SNR, and channel / airtime / noise-floor statistics. On
/// Heltec boards it also answers `CMD_STAT_BAT` and `CMD_STAT_TEMP` on the
/// channel-stats cadence once the battery sampler is ready.
const RNODE_PROTOCOL: (u8, u8) = (1, 52);

fn main() -> Result<(), String> {
    if env::var_os("CARGO_FEATURE_FIRMWARE").is_some() {
        embuild::espidf::sysenv::output();
    }

    println!("cargo:rerun-if-env-changed=ESP_IDF_SDKCONFIG_DEFAULTS");
    println!("cargo:rerun-if-env-changed=RNS_ESP32_BT_OPEN_DEFAULT");
    println!("cargo:rerun-if-env-changed=RNS_ESP32_CONTROL_PUBKEYS");
    println!("cargo:rerun-if-changed=sdkconfig.v4");
    println!("cargo:rerun-if-changed=sdkconfig.v4.console");

    let v4_board = env::var_os("CARGO_FEATURE_BOARD_V4_GC1109").is_some()
        || env::var_os("CARGO_FEATURE_BOARD_V4_KCT8103L").is_some();
    if v4_board {
        let defaults = env::var("ESP_IDF_SDKCONFIG_DEFAULTS").unwrap_or_default();
        if !sdkconfig_list::contains_entry(&defaults, "sdkconfig.v4") {
            return Err(
                "Heltec V4 board features require sdkconfig.v4 as its own entry in \
                 ESP_IDF_SDKCONFIG_DEFAULTS \
                 (e.g. ESP_IDF_SDKCONFIG_DEFAULTS=\"sdkconfig.defaults;sdkconfig.v4\"). \
                 sdkconfig.v4.console does not select the 16 MB flash."
                    .into(),
            );
        }
    }

    println!("cargo:rerun-if-changed=../.git/HEAD");
    println!("cargo:rerun-if-changed=../.git/refs");

    let pkg_version = env!("CARGO_PKG_VERSION");
    let mut parts = pkg_version.split('.');
    let major = parts.next().unwrap_or("0").parse::<u8>().unwrap_or(0);
    let minor = parts.next().unwrap_or("0").parse::<u8>().unwrap_or(0);

    let commit_count = git_output(&["rev-list", "--count", "HEAD"]).unwrap_or_else(|| "0".into());
    let commit_hash =
        git_output(&["rev-parse", "--short", "HEAD"]).unwrap_or_else(|| "unknown".into());
    let dirty = Command::new("git")
        .args(["diff", "--quiet", "--ignore-submodules", "HEAD", "--"])
        .status()
        .map(|status| !status.success())
        .unwrap_or(false);

    let full_version = if dirty {
        format!("{}.{}.{}-{}-dirty", major, minor, commit_count, commit_hash)
    } else {
        format!("{}.{}.{}-{}", major, minor, commit_count, commit_hash)
    };

    let out_dir = PathBuf::from(env::var("OUT_DIR").map_err(|e| format!("OUT_DIR: {e}"))?);
    let version_rs = out_dir.join("firmware_version.rs");
    fs::write(
        &version_rs,
        format!(
            "pub const PKG_VERSION: &str = {:?};\n\
             pub const FULL_VERSION: &str = {:?};\n\
             pub const GIT_HASH: &str = {:?};\n\
             pub const COMMIT_COUNT: &str = {:?};\n\
             pub const DIRTY: bool = {};\n\
             pub const RNODE_PROTOCOL_MAJOR: u8 = {};\n\
             pub const RNODE_PROTOCOL_MINOR: u8 = {};\n",
            pkg_version,
            full_version,
            commit_hash,
            commit_count,
            dirty,
            RNODE_PROTOCOL.0,
            RNODE_PROTOCOL.1
        ),
    )
    .map_err(|e| format!("write firmware_version.rs: {e}"))?;

    let control_rs = out_dir.join("control_build_config.rs");
    fs::write(
        &control_rs,
        build_control_config(
            env::var("RNS_ESP32_CONTROL_PUBKEYS").ok(),
            env::var("RNS_ESP32_BT_OPEN_DEFAULT").ok(),
        )?,
    )
    .map_err(|e| format!("write control_build_config.rs: {e}"))?;
    Ok(())
}

fn git_output(args: &[&str]) -> Option<String> {
    Command::new("git")
        .args(args)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|stdout| stdout.trim().to_string())
}

fn build_control_config(
    pubkeys_env: Option<String>,
    ble_default_env: Option<String>,
) -> Result<String, String> {
    let keys = parse_control_pubkeys(pubkeys_env.as_deref())
        .map_err(|err| format!("invalid RNS_ESP32_CONTROL_PUBKEYS: {err}"))?;
    let ble_default = parse_bool_env(ble_default_env.as_deref(), false)
        .map_err(|err| format!("invalid RNS_ESP32_BT_OPEN_DEFAULT: {err}"))?;

    let mut rendered = String::new();
    rendered.push_str(&format!(
        "pub const CONTROL_CONTROLLER_COUNT: usize = {};\n",
        keys.len()
    ));
    rendered.push_str("pub const CONTROL_CONTROLLER_KEYS: [[u8; 64]; 3] = [\n");
    for idx in 0..MAX_CONTROL_IDENTITIES {
        if let Some(key) = keys.get(idx) {
            rendered.push_str("    [");
            for (byte_idx, byte) in key.iter().enumerate() {
                if byte_idx > 0 {
                    rendered.push_str(", ");
                }
                rendered.push_str(&format!("0x{byte:02X}"));
            }
            rendered.push_str("],\n");
        } else {
            rendered.push_str("    [0u8; 64],\n");
        }
    }
    rendered.push_str("];\n");
    rendered.push_str(&format!(
        "pub const BLE_OPEN_CONTROL_DEFAULT: bool = {};\n",
        ble_default
    ));
    Ok(rendered)
}

fn parse_control_pubkeys(value: Option<&str>) -> Result<Vec<[u8; 64]>, String> {
    let Some(value) = value.map(str::trim) else {
        return Ok(Vec::new());
    };
    if value.is_empty() {
        return Ok(Vec::new());
    }

    let mut keys = Vec::new();
    for entry in value.split(',').map(str::trim) {
        if entry.is_empty() {
            return Err("empty controller public key entry".into());
        }
        let bytes = parse_hex(entry)?;
        if bytes.len() != 64 {
            return Err(format!(
                "controller public key must be exactly 64 bytes, got {} bytes",
                bytes.len()
            ));
        }
        let mut key = [0u8; 64];
        key.copy_from_slice(&bytes);
        if keys.contains(&key) {
            return Err("duplicate controller public key".into());
        }
        keys.push(key);
    }

    if keys.len() > MAX_CONTROL_IDENTITIES {
        return Err(format!(
            "at most {MAX_CONTROL_IDENTITIES} controller identities are supported"
        ));
    }

    Ok(keys)
}

fn parse_bool_env(value: Option<&str>, default: bool) -> Result<bool, String> {
    let Some(value) = value.map(str::trim) else {
        return Ok(default);
    };
    if value.is_empty() {
        return Ok(default);
    }

    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("expected boolean value, got {value:?}")),
    }
}

fn parse_hex(input: &str) -> Result<Vec<u8>, String> {
    if !input.len().is_multiple_of(2) {
        return Err("hex string must have even length".into());
    }

    let mut bytes = Vec::with_capacity(input.len() / 2);
    let chars: Vec<_> = input.as_bytes().to_vec();
    for pair in chars.as_chunks::<2>().0 {
        let hi = decode_hex_nibble(pair[0])?;
        let lo = decode_hex_nibble(pair[1])?;
        bytes.push((hi << 4) | lo);
    }
    Ok(bytes)
}

fn decode_hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("invalid hex character {:?}", byte as char)),
    }
}
