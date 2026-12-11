# rns-esp32

Reticulum LoRa transport node firmware for **Heltec WiFi LoRa 32 (V3 and V4)** with SX1262 radio.

## Hardware

- **Board**: Heltec WiFi LoRa 32 (V3 or V4) — ESP32-S3. **V3 is the default build** (no extra Cargo feature).
- **Radio**: SX1262 LoRa module (built-in)
- **Display**: SSD1306/SSD1315 128x64 OLED (built-in)
- **Frequency**: 868 MHz (EU band, configurable)

### V3 (default)

- USB serial: CP2102 UART bridge on GPIO43/44 (UART0)
- Standalone default TX: **14 dBm** at the SX1262 (`RNS_ESP32_LORA_TXPOWER` overrides)

### V4 (feature + sdkconfig overlay)

Heltec V4 adds an external front-end (FEM) and native USB-C (no CP2102). Pick the feature that matches the **silkscreen / FEM on your board** — a V4.2 image on V4.3.1 hardware drives the wrong GPIO:

| Cargo feature | Board | FEM TX GPIO (high only while transmitting) |
|---------------|-------|---------------------------------------------|
| `board-v4-gc1109` | V4.2 GC1109 | GPIO46 (PA enable) |
| `board-v4-kct8103l` | V4.3.1 KCT8103L | GPIO5 (CTX; LNA in path while receiving) |

Both V4 profiles power the FEM with **GPIO7** (LDO) and **GPIO2** (chip enable) before radio init. The SX1262 still uses **DIO2** as RF switch control (`SetDio2AsRfSwitchCtrl`), as on V3.

- USB serial: **USB Serial/JTAG** on the USB-C port (not UART0)
- Flash: **16 MB** (`sdkconfig.v4`)
- Standalone default TX: **5 dBm** at the SX1262 (the FEM adds gain; not a calibrated ERP). In **bridge mode**, the host’s `CMD_TXPOWER` value is written to the chip unchanged and echoed back.
- Targets the **R2** (quad PSRAM) pinout; **R8** (octal PSRAM) is out of scope. PSRAM is not enabled.

## Features

- **Dual mode operation**:
  - **Standalone**: Runs a full Reticulum transport node over LoRa, sending with listen before talk as RNode firmware does (see RNode Bridge Mode)
  - **RNode Bridge**: Acts as a KISS interface over USB serial for a PC running `rns-net`
- LoRa packet transport for Reticulum network, framed on air as RNode firmware frames it (a header byte per packet, frames up to 508 bytes split over two packets), so it interoperates with RNode-based Reticulum nodes
- OLED display with multiple info pages (cycled via short-press PRG button)
- Identity persistence via NVS (Non-Volatile Storage)
- Signed control-plane support over LoRa for up to 3 build-time controller identities
- Persistent BLE-open policy backed by NVS, with a compile-time default
- Interface access codes (IFAC) on the LoRa interface in standalone mode, set at build time (see Configuration)
- Button gestures:
  - **Short press**: Cycle display page
  - **Double press**: Send ping broadcast
- **Long press (>800ms)**: Trigger Reticulum announce

## Authenticated Control Plane

The firmware can compile in up to 3 controller public keys and accept signed control packets over LoRa in standalone mode.

- Request destination: `rns_esp32.control.<node_identity_hash>`
- Reply destination: `rns_esp32.control.reply.<controller_identity_hash>`
- Supported commands:
  - `GetRadio`
  - `SetRadio`
  - `GetBlePolicy`
  - `SetBlePolicy`

`SetRadio` changes the active standalone radio config at runtime only. It does not persist across reboot.

When a `SetRadio` command is accepted, the node immediately applies the new values to the SX1262 and updates the standalone OLED radio page to show the active runtime configuration. This makes it possible to remotely verify what the node is currently using from the device itself, even if the controller is running on another `rns-rs` platform.

`SetBlePolicy` controls whether the existing BLE bridge mode is open to any nearby BLE client. That policy is persisted in NVS.

The node now announces both its transport destination and its control destination when you trigger an announce.

## RNode Bridge Mode

When a PC connects via USB serial and sends an RNode DETECT handshake, the device automatically switches from standalone mode to bridge mode. In bridge mode it:

- Responds to the RNode KISS protocol (DETECT, FW_VERSION, PLATFORM, MCU) and reports RNode protocol 1.52, so both `rns-net` and upstream Python Reticulum (`RNodeInterface`) can use it as an RNode
- Accepts radio configuration commands (frequency, bandwidth, SF, CR, TX power) and echoes them, as hosts validate
- Bridges KISS data frames between USB serial and the SX1262 LoRa radio, sending RSSI/SNR stats before each received frame
- Queues frames from the host and sends them with listen before talk (DIFS plus random backoff, carrier detect from the SX1262's preamble/header flags), as RNode firmware does
- Enforces the host's short- and long-term airtime limits (`airtime_limit_short` / `airtime_limit_long`)
- Stays in bridge mode once the host has switched the radio on, until the host sends LEAVE, a BLE host disconnects or the board resets; before that, 30 seconds without host serial activity reverts it to standalone mode
- Reports radio statistics as RNode firmware does: channel load, airtime, noise floor and interference about once a second (`CMD_STAT_CHTM`), the PHY timing when the radio comes on (`CMD_STAT_PHYPRM`), the CSMA contention window when it changes (`CMD_STAT_CSMA`), and packet counts on request (`CMD_STAT_RX` / `CMD_STAT_TX`)
- Samples the Heltec battery divider (GPIO1/GPIO37) and the ESP32-S3 die temperature about once a second in bridge mode, and emits RNode KISS `CMD_STAT_BAT` (0x27) and `CMD_STAT_TEMP` (0x29) on that cadence after ten seconds of readings. The percentage comes from the averaged divider voltage; charging, discharging or charged is judged from how that voltage moves over the last few minutes, so it reads unknown for the first minute, and it stays unknown when no cell is detected
- Answers `CMD_DISP_INT` (0x45) in bridge mode so `rnodeconf -D` / `--display` adjusts OLED contrast (0–255); not persisted across reboot unless you save device config elsewhere

Use the `rnode_lora` example from `rns-net` to connect from a PC:

```bash
RUST_LOG=info cargo run --example rnode_lora -- /dev/ttyUSB0
```

## Firmware Versioning

The firmware now embeds two version forms:

- **RNode protocol version**: the `FW_VERSION` response reports the RNode protocol level the bridge implements (1.52, `RNODE_PROTOCOL` in `build.rs`), not the crate version
- **Full build version**: `major.minor.commit_count-short_hash[-dirty]` of this crate, in the `FW_DETAIL` response and the startup logs

Example:

```text
0.1.131-706648c-dirty
```

The `-dirty` suffix means the repository had uncommitted changes at build time.

## Pre-built Firmware

Pre-built flashable images are available on the
[GitHub Releases](https://github.com/lelloman/rns-rs/releases) page.

Flash with esptool:
```bash
esptool.py write_flash 0x0 rns-esp32-vX.Y.Z-esp32s3.bin
```

Or with espflash:
```bash
espflash write-bin 0x0 rns-esp32-vX.Y.Z-esp32s3.bin
```

## Prerequisites

1. Install Rust with ESP target support:
   ```bash
   cargo install espup
   espup install
   . $HOME/export-esp.sh
   ```

2. Install `espflash` for flashing:
   ```bash
   cargo install espflash
   ```

3. Connect your board via USB (V3: CP2102 port; V4: USB-C).

## Building

**Heltec V3 (default):**

```bash
cd rns-esp32
cargo build --features firmware --target xtensa-esp32s3-espidf --release
```

**Heltec V4** (example: V4.3.1 KCT8103L; use `board-v4-gc1109` for V4.2):

```bash
cd rns-esp32
ESP_IDF_SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.v4" \
  cargo build --features "firmware,board-v4-kct8103l" \
  --target xtensa-esp32s3-espidf --release
```

Flash V4 images with `espflash` over the same USB-C port used for KISS.

Optional build-time control config:

```bash
export RNS_ESP32_CONTROL_PUBKEYS="<128-hex-char-pubkey>[,<128-hex-char-pubkey>...]"
export RNS_ESP32_BT_OPEN_DEFAULT=false
cargo build --features firmware --target xtensa-esp32s3-espidf --release
```

- `RNS_ESP32_CONTROL_PUBKEYS` accepts 0-3 comma-separated 64-byte public keys in hex
- `RNS_ESP32_BT_OPEN_DEFAULT` sets the compile-time default for the persisted BLE-open policy
- if `RNS_ESP32_CONTROL_PUBKEYS` is unset, the signed LoRa control plane is not enabled

## Flashing

```bash
cargo run --features firmware --target xtensa-esp32s3-espidf --release
```

Or manually:
```bash
espflash flash --monitor target/xtensa-esp32s3-espidf/release/rns-esp32
```

## Host-Side Tests

The crate now exposes host-testable protocol and state helpers, so the default test command no longer tries to flash hardware:

```bash
cd rns-esp32
cargo test
```

Use the explicit Xtensa target plus `--features firmware` for firmware-only builds and on-device checks.

## Hardware-In-The-Loop Testing

For real RF regression testing, connect two Heltec V3 boards to the same host and run (either board may run upstream RNode firmware instead, which checks over-the-air compatibility with it):

```bash
RUST_LOG=info cargo run -p rns-net --example rnode_hil -- /dev/ttyUSB0 /dev/ttyUSB1 868.0
```

The runner will:

- detect both boards over USB serial
- configure matching LoRa settings on both radios
- verify packet delivery A -> B and B -> A, for a short frame and for frames split over two LoRa packets (400 and 508 bytes)
- send `LEAVE` and verify both boards can be detected again

This is intended for bench or lab runners, not always-on CI without dedicated hardware.

## Configuration

The LoRa channel defaults to 868 MHz, 125 kHz, SF8, CR 4/5 (`src/config.rs`). Standalone TX defaults to **14 dBm on V3** and **5 dBm on V4** board features. Build-time overrides:

- `RNS_ESP32_LORA_FREQUENCY` (Hz), `RNS_ESP32_LORA_BANDWIDTH` (Hz), `RNS_ESP32_LORA_SF`, `RNS_ESP32_LORA_CR` (5 to 8), `RNS_ESP32_LORA_TXPOWER` (dBm)
- `RNS_ESP32_ANNOUNCE_INTERVAL`: announce the node's destinations every this many seconds from boot; unset or 0 announces only on a long button press
- `RNS_ESP32_IFAC_NETNAME`, `RNS_ESP32_IFAC_PASSPHRASE`: the interface access code, as `network_name` and `passphrase` on a Reticulum interface; either or both enable IFAC, and then only nodes with the same values can exchange packets with this one. Neither (the default) leaves the interface open, and frames that carry an access code are dropped, as Reticulum does
- `RNS_ESP32_IFAC_SIZE`: the access code length in bits, as `ifac_size` (8 to 512; default 64, RNode interfaces' default)

IFAC applies to standalone mode only. In bridge mode the host applies its own interface's IFAC, as with any RNode.

Standalone announces are sent without a Reticulum stamp, and this node does not enforce stamps on traffic it hears. The default stamp cost is not practical to compute on the ESP32. A peer that still requires stamps will drop this node's announces. In bridge mode the host applies its own stamp policy.

The preamble length and low data rate optimization follow from the channel exactly as RNode firmware derives them (`src/modem.rs`), and the SX1262 is set up as RNode firmware sets it up (sync word `0x1424`, boosted RX gain, the IQ and modulation-quality errata), so the node shares a channel with RNodes and with [creticulum](https://github.com/lelloman/creticulum)'s ESP32 node.

The board pinout and partition table are also part of the firmware configuration.

Build-time environment variables also control the authenticated LoRa control plane and the default BLE-open policy (below).

### Console Builds

The firmware keeps UART0 (the USB serial port) quiet for RNode bridge mode. For watching a standalone node, a test build can log there instead:

```bash
ESP_IDF_SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.console" CARGO_TARGET_DIR=target-console \
  cargo build --features firmware --target xtensa-esp32s3-espidf --release
```

A separate target directory inside the crate keeps the console ESP-IDF build apart from the regular one.

**V4 console** (logs on USB Serial/JTAG; do not use the same image for KISS bridge testing). `sdkconfig.v4` has to stay in that list as its own entry. `sdkconfig.v4.console` only moves logs onto USB Serial/JTAG; it does not select the 16 MB flash.

```bash
ESP_IDF_SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.v4;sdkconfig.v4.console" \
  CARGO_TARGET_DIR=target-console-v4 \
  cargo build --features "firmware,board-v4-kct8103l" \
  --target xtensa-esp32s3-espidf --release
```

### Interop With creticulum

`tools/creticulum_announce.py` checks announces both ways between this firmware and creticulum's `ports/esp-idf/lora-node` on two boards. Build a console image on creticulum's channel that announces on its own:

```bash
ESP_IDF_SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.console" CARGO_TARGET_DIR=target-console \
RNS_ESP32_LORA_FREQUENCY=869525000 RNS_ESP32_LORA_SF=7 RNS_ESP32_LORA_TXPOWER=2 RNS_ESP32_ANNOUNCE_INTERVAL=30 \
  cargo build --features firmware --target xtensa-esp32s3-espidf --release
python3 tools/creticulum_announce.py --rns /dev/ttyUSB0 --creticulum /dev/ttyUSB1
```

It passes when each node has verified the other's announce.

## Transport Memory Profile

The ESP32 firmware now uses an explicit constrained `TransportConfig` profile instead of relying on the large desktop/server defaults from `rns-core`.

- `packet_hashlist_max_entries = 1024`
- `packet_hashlist_allocation = eager`
- `max_discovery_pr_tags = 256`
- `max_path_destinations = 256`
- `max_tunnel_destinations_total = 128`
- `max_reverse_entries = 512`
- `max_link_entries = 64`
- `known_destinations_ttl = 24h`
- `max_paths_per_destination = 2`
- `announce_signature_cache_max_entries = 256`
- `announce_signature_cache_ttl = 600` (10 min)
- `announce_queue_max_entries = 64`

These caps bound the main transport tables that would otherwise grow only by TTL eviction. If you are operating an ESP32 node from another `rns-rs` platform, these are the limits the device is using unless you change the firmware profile.

## Display Pages

1. **Stats**: Identity hash (short), TX/RX byte counters, announce count
2. **Radio Info**: Active frequency, SF, bandwidth, coding rate, TX power
3. **Identity**: Full 32-byte identity hash

In standalone mode, the radio page reflects the current active runtime radio configuration. In bridge mode, the bridge radio page reflects the bridge-specific radio settings while the bridge is active.

## Architecture

```
main.rs         - Hardware init, thread spawning, mode switching
├── lora.rs     - SX1262 SPI driver (TX/RX), radio reconfiguration
├── rnode.rs    - RNode KISS protocol handler, USB bridge mode
├── display.rs  - SSD1306 OLED rendering
├── button.rs   - GPIO0 button with gesture detection
├── driver.rs   - Event loop, TransportEngine integration
├── power.rs    - Battery estimate and KISS telemetry frames
├── power_hw.rs - ADC / die-temperature sampling (firmware)
├── ifac.rs     - Interface Access Code crypto
├── rng.rs      - Hardware RNG wrapper
└── config.rs   - Pin assignments, LoRa params
```

## License

Same as parent project.
