//! SX1262 LoRa radio interface for Heltec WiFi LoRa 32 V3/V4.
//!
//! Half-duplex: reader keeps radio in continuous RX. Writer briefly locks,
//! switches to TX, sends, then returns to RX. Each LoRa packet = one
//! Reticulum frame (no HDLC/KISS framing).

use core::num::NonZeroU32;

use esp_idf_hal::delay::TickType;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use esp_idf_hal::gpio::{AnyIOPin, Input, InterruptType, Output, PinDriver};
use esp_idf_hal::spi::{self, SpiDeviceDriver, SpiDriver};
use esp_idf_hal::task::notification::Notification;
use esp_idf_hal::units::Hertz;
use rns_esp32::airframe::{self, Reassembler};
use rns_esp32::modem;

use crate::config;
use crate::util::LockExt;
use rns_esp32::protocol::RadioConfig;

// SX1262 opcodes
const OPCODE_SET_STANDBY: u8 = 0x80;
const OPCODE_SET_PACKET_TYPE: u8 = 0x8A;
const OPCODE_SET_RF_FREQUENCY: u8 = 0x86;
const OPCODE_SET_PA_CONFIG: u8 = 0x95;
const OPCODE_SET_TX_PARAMS: u8 = 0x8E;
const OPCODE_SET_MODULATION_PARAMS: u8 = 0x8B;
const OPCODE_SET_PACKET_PARAMS: u8 = 0x8C;
const OPCODE_SET_BUFFER_BASE_ADDRESS: u8 = 0x8F;
const OPCODE_WRITE_BUFFER: u8 = 0x0E;
const OPCODE_READ_BUFFER: u8 = 0x1E;
const OPCODE_SET_DIO_IRQ_PARAMS: u8 = 0x08;
const OPCODE_GET_IRQ_STATUS: u8 = 0x12;
const OPCODE_CLEAR_IRQ_STATUS: u8 = 0x02;
const OPCODE_SET_RX: u8 = 0x82;
const OPCODE_SET_TX: u8 = 0x83;
const OPCODE_GET_RX_BUFFER_STATUS: u8 = 0x13;
const OPCODE_GET_PACKET_STATUS: u8 = 0x14;
const OPCODE_GET_RSSI_INST: u8 = 0x15;
const OPCODE_SET_DIO3_AS_TCXO_CTRL: u8 = 0x97;
const OPCODE_SET_DIO2_AS_RF_SWITCH_CTRL: u8 = 0x9D;
const OPCODE_CALIBRATE: u8 = 0x89;
const OPCODE_SET_REGULATOR_MODE: u8 = 0x96;
const OPCODE_WRITE_REGISTER: u8 = 0x0D;
const OPCODE_READ_REGISTER: u8 = 0x1D;

/// IQ polarity setup; bit 2 must be set again after every SetPacketParams
/// for standard IQ (SX1262 errata 15.4), as RNode firmware does.
const REG_IQ_POLARITY: u16 = 0x0736;
/// LNA gain; RNode firmware sets boosted RX gain (0x96).
const REG_RX_GAIN: u16 = 0x08AC;
/// Modulation quality; bit 2 set for every bandwidth but 500 kHz (SX1262
/// errata 15.1), as RNode firmware does.
const REG_TX_MODULATION: u16 = 0x0889;
/// TX clamp; bits 4:1 set for better resistance to antenna mismatch
/// (SX1262 errata 15.2), as RNode firmware does.
const REG_TX_CLAMP: u16 = 0x08D8;

// IRQ masks
const IRQ_TX_DONE: u16 = 0x0001;
const IRQ_RX_DONE: u16 = 0x0002;
const IRQ_PREAMBLE_DETECTED: u16 = 0x0004;
const IRQ_HEADER_VALID: u16 = 0x0010;
const IRQ_CRC_ERR: u16 = 0x0040;
const IRQ_TIMEOUT: u16 = 0x0200;
/// Flags that show a packet is on air before it has arrived: carrier detect.
const IRQ_CARRIER: u16 = IRQ_PREAMBLE_DETECTED | IRQ_HEADER_VALID;
const IRQ_ALL: u16 = IRQ_TX_DONE | IRQ_RX_DONE | IRQ_CRC_ERR | IRQ_TIMEOUT | IRQ_CARRIER;
const MAX_SPI_FRAME: usize = 258;
const MAX_TX_WRITE_BUFFER: usize = 256;

// Standby modes
const STANDBY_RC: u8 = 0x00;

// Packet type
const PACKET_TYPE_LORA: u8 = 0x01;

/// Opaque handle to the SX1262 radio behind a mutex.
pub(crate) struct Radio {
    spi: SpiDeviceDriver<'static, SpiDriver<'static>>,
    cs: PinDriver<'static, Output>,
    rst: PinDriver<'static, Output>,
    busy: PinDriver<'static, Input>,
    /// Rebuilds frames split over two LoRa packets.
    reassembler: Reassembler,
    /// The preamble for the current channel, in symbols.
    preamble: u16,
    /// RSSI (dBm) and raw SNR (quarter dB) of the last packet received.
    last_packet_stats: (i16, i8),
    /// The current channel's spreading factor and bandwidth.
    spreading_factor: u8,
    bandwidth: u32,
    /// When the radio first reported a preamble / a valid header that has
    /// not yet completed as a packet.
    preamble_since: Option<std::time::Instant>,
    header_since: Option<std::time::Instant>,
    /// V4 front-end PA / CTX: high only during TX (GPIO46 or GPIO5).
    fem_tx: Option<PinDriver<'static, Output>>,
}

impl Radio {
    fn fem_prepare_tx(&mut self) {
        if let Some(pin) = self.fem_tx.as_mut() {
            pin.set_high().ok();
        }
    }

    fn fem_prepare_rx(&mut self) {
        if let Some(pin) = self.fem_tx.as_mut() {
            pin.set_low().ok();
        }
    }

    /// Wait until the BUSY pin goes low (radio ready).
    fn wait_busy(&self) {
        while self.busy.is_high() {
            thread::sleep(Duration::from_micros(100));
        }
    }

    /// Execute an SPI command (opcode + params), no response read.
    fn cmd(&mut self, opcode: u8, params: &[u8]) {
        self.wait_busy();
        let len = 1 + params.len();
        let mut buf = [0u8; MAX_SPI_FRAME];
        debug_assert!(len <= buf.len());
        buf[0] = opcode;
        buf[1..len].copy_from_slice(params);

        self.cs.set_low().ok();
        let _ = self.spi.write(&buf[..len]);
        self.cs.set_high().ok();
    }

    /// Execute an SPI command and read `resp_len` response bytes.
    fn cmd_read(&mut self, opcode: u8, params: &[u8], resp_len: usize) -> Vec<u8> {
        self.wait_busy();
        let tx_len = 1 + params.len() + 1 + resp_len;
        debug_assert!(tx_len <= MAX_SPI_FRAME);

        let mut tx = [0u8; MAX_SPI_FRAME];
        tx[0] = opcode;
        tx[1..1 + params.len()].copy_from_slice(params);
        let mut rx = [0u8; MAX_SPI_FRAME];

        self.cs.set_low().ok();
        let _ = self.spi.transfer(&mut rx[..tx_len], &tx[..tx_len]);
        self.cs.set_high().ok();

        let start = 1 + params.len() + 1;
        rx[start..tx_len].to_vec()
    }

    fn write_register(&mut self, address: u16, value: u8) {
        self.cmd(
            OPCODE_WRITE_REGISTER,
            &[(address >> 8) as u8, address as u8, value],
        );
    }

    fn read_register(&mut self, address: u16) -> u8 {
        self.cmd_read(
            OPCODE_READ_REGISTER,
            &[(address >> 8) as u8, address as u8],
            1,
        )[0]
    }

    /// Modulation, preamble and the bandwidth-dependent errata setting, as
    /// RNode firmware derives them from the channel.
    fn set_modulation(&mut self, spreading_factor: u8, bandwidth: u32, coding_rate: u8) {
        let bw_param = match bandwidth {
            7_800 => 0x00,
            10_400 => 0x08,
            15_600 => 0x01,
            20_800 => 0x09,
            31_250 => 0x02,
            41_700 => 0x0A,
            62_500 => 0x03,
            125_000 => 0x04,
            250_000 => 0x05,
            500_000 => 0x06,
            _ => 0x04,
        };
        let ldro = modem::low_data_rate(spreading_factor, bandwidth) as u8;
        self.cmd(
            OPCODE_SET_MODULATION_PARAMS,
            &[spreading_factor, bw_param, coding_rate - 4, ldro],
        );
        self.preamble = modem::preamble_symbols(spreading_factor, bandwidth, coding_rate);
        self.spreading_factor = spreading_factor;
        self.bandwidth = bandwidth;
        let quality = self.read_register(REG_TX_MODULATION);
        let quality = if bandwidth == 500_000 {
            quality & !0x04
        } else {
            quality | 0x04
        };
        self.write_register(REG_TX_MODULATION, quality);
    }

    /// Packet params (explicit header, CRC, standard IQ) for a payload of
    /// `length`, then the IQ errata fix.
    fn set_packet_params(&mut self, length: u8) {
        let crc = if config::LORA_CRC_ON { 0x01 } else { 0x00 };
        self.cmd(
            OPCODE_SET_PACKET_PARAMS,
            &[
                (self.preamble >> 8) as u8,
                self.preamble as u8,
                0x00, // explicit header
                length,
                crc,
                0x00, // standard IQ
            ],
        );
        let iq = self.read_register(REG_IQ_POLARITY);
        self.write_register(REG_IQ_POLARITY, iq | 0x04);
    }

    /// Hardware reset the radio.
    fn reset(&mut self) {
        self.rst.set_low().ok();
        thread::sleep(Duration::from_millis(10));
        self.rst.set_high().ok();
        thread::sleep(Duration::from_millis(20));
        self.wait_busy();
    }

    /// Set standby mode (RC oscillator).
    fn set_standby(&mut self) {
        self.cmd(OPCODE_SET_STANDBY, &[STANDBY_RC]);
    }

    /// Configure TCXO on DIO3 (Heltec V3 uses TCXO at 1.8V).
    fn set_dio3_tcxo(&mut self) {
        // voltage = 0x02 (1.8V), timeout = 320 * 15.625us ≈ 5ms
        self.cmd(OPCODE_SET_DIO3_AS_TCXO_CTRL, &[0x02, 0x00, 0x01, 0x40]);
    }

    /// Calibrate all blocks.
    fn calibrate(&mut self) {
        self.cmd(OPCODE_CALIBRATE, &[0x7F]);
        thread::sleep(Duration::from_millis(10));
    }

    /// Set regulator mode to DC-DC.
    fn set_regulator_dc_dc(&mut self) {
        self.cmd(OPCODE_SET_REGULATOR_MODE, &[0x01]);
    }

    /// Configure radio for LoRa operation.
    fn configure(&mut self) {
        self.set_standby();
        self.set_dio3_tcxo();
        self.calibrate();
        self.set_regulator_dc_dc();

        // Set packet type to LoRa
        self.cmd(OPCODE_SET_PACKET_TYPE, &[PACKET_TYPE_LORA]);

        // The Heltec V3's antenna switch is driven by DIO2: the SX1262 must
        // switch it to the PA while transmitting, as RNode firmware sets up
        // (DIO2_AS_RF_SWITCH). Without it the board transmits through the
        // receive path, about 25 dB down.
        self.cmd(OPCODE_SET_DIO2_AS_RF_SWITCH_CTRL, &[0x01]);

        // Set RF frequency
        let frf = ((config::LORA_FREQUENCY as u64) << 25) / 32_000_000;
        self.cmd(
            OPCODE_SET_RF_FREQUENCY,
            &[
                (frf >> 24) as u8,
                (frf >> 16) as u8,
                (frf >> 8) as u8,
                frf as u8,
            ],
        );

        // PA config for SX1262: paDutyCycle=0x04, hpMax=0x07, deviceSel=0x00 (SX1262), paLut=0x01
        let clamp = self.read_register(REG_TX_CLAMP);
        self.write_register(REG_TX_CLAMP, clamp | (0x0F << 1));
        self.cmd(OPCODE_SET_PA_CONFIG, &[0x04, 0x07, 0x00, 0x01]);

        // TX params: power, rampTime (0x04 = 200us)
        self.cmd(OPCODE_SET_TX_PARAMS, &[config::LORA_TX_POWER as u8, 0x04]);

        self.set_modulation(
            config::LORA_SPREADING_FACTOR,
            config::LORA_BANDWIDTH,
            config::LORA_CODING_RATE,
        );
        self.write_register(REG_RX_GAIN, 0x96);

        // One 256-byte buffer, shared. The radio is half-duplex, so TX and RX
        // both start at 0. Splitting it (RX at 128) leaves 128 bytes for a
        // received packet, and an announce is ~168 bytes on air: the ping
        // fits, the announce is truncated and fails the CRC.
        self.cmd(OPCODE_SET_BUFFER_BASE_ADDRESS, &[0x00, 0x00]);

        // DIO1 IRQ: map TxDone + RxDone + CrcErr + Timeout to DIO1. The
        // carrier flags are latched for carrier detect but do not wake DIO1.
        let dio1_mask = IRQ_TX_DONE | IRQ_RX_DONE | IRQ_CRC_ERR | IRQ_TIMEOUT;
        let irq_mask = dio1_mask | IRQ_CARRIER;
        self.cmd(
            OPCODE_SET_DIO_IRQ_PARAMS,
            &[
                (irq_mask >> 8) as u8,
                irq_mask as u8, // IRQ mask
                (dio1_mask >> 8) as u8,
                dio1_mask as u8, // DIO1 mask
                0x00,
                0x00, // DIO2 mask
                0x00,
                0x00, // DIO3 mask
            ],
        );
    }

    /// Set packet params for RX mode (max payload length, explicit header, CRC).
    fn set_rx_packet_params(&mut self) {
        self.set_packet_params(config::LORA_MTU as u8);
    }

    /// Enter continuous RX mode with proper packet params.
    pub(crate) fn set_rx_continuous(&mut self) {
        self.fem_prepare_rx();
        self.set_rx_packet_params();
        // timeout = 0xFFFFFF means continuous
        self.cmd(OPCODE_SET_RX, &[0xFF, 0xFF, 0xFF]);
    }

    /// Get IRQ status.
    fn get_irq_status(&mut self) -> u16 {
        let resp = self.cmd_read(OPCODE_GET_IRQ_STATUS, &[], 2);
        ((resp[0] as u16) << 8) | resp[1] as u16
    }

    /// Clear IRQ flags.
    fn clear_irq(&mut self, mask: u16) {
        self.cmd(OPCODE_CLEAR_IRQ_STATUS, &[(mask >> 8) as u8, mask as u8]);
    }

    /// Transmit a frame. Sets packet params, writes buffer, triggers TX, waits for TxDone.
    pub(crate) fn transmit(&mut self, data: &[u8]) -> std::io::Result<()> {
        if data.len() > config::LORA_MTU as usize {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "frame exceeds LoRa MTU",
            ));
        }

        self.set_standby();

        self.set_packet_params(data.len() as u8);

        // Write data to TX buffer at offset 0
        let mut buf = [0u8; MAX_TX_WRITE_BUFFER];
        let write_len = data.len() + 1;
        buf[0] = 0x00; // offset
        buf[1..write_len].copy_from_slice(data);
        self.cmd(OPCODE_WRITE_BUFFER, &buf[..write_len]);

        // Clear all IRQs and start TX (no timeout)
        self.clear_irq(IRQ_ALL);
        self.fem_prepare_tx();
        self.cmd(OPCODE_SET_TX, &[0x00, 0x00, 0x00]);

        // Wait for TxDone or timeout
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if std::time::Instant::now() > deadline {
                self.set_standby();
                self.fem_prepare_rx();
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "TX timeout",
                ));
            }
            let irq = self.get_irq_status();
            if irq & IRQ_TX_DONE != 0 {
                self.clear_irq(IRQ_TX_DONE);
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }

        self.fem_prepare_rx();
        Ok(())
    }

    /// Reconfigure the radio with new parameters from the PC (RNode bridge mode).
    /// Puts the radio in standby, applies new modulation/frequency/power settings,
    /// then enters continuous RX.
    pub(crate) fn reconfigure(
        &mut self,
        frequency: u32,
        bandwidth: u32,
        spreading_factor: u8,
        coding_rate: u8,
        tx_power: i8,
    ) {
        self.set_standby();

        // Set RF frequency
        let frf = ((frequency as u64) << 25) / 32_000_000;
        self.cmd(
            OPCODE_SET_RF_FREQUENCY,
            &[
                (frf >> 24) as u8,
                (frf >> 16) as u8,
                (frf >> 8) as u8,
                frf as u8,
            ],
        );

        // PA config for SX1262
        let clamp = self.read_register(REG_TX_CLAMP);
        self.write_register(REG_TX_CLAMP, clamp | (0x0F << 1));
        self.cmd(OPCODE_SET_PA_CONFIG, &[0x04, 0x07, 0x00, 0x01]);

        // TX params
        self.cmd(OPCODE_SET_TX_PARAMS, &[tx_power as u8, 0x04]);

        self.set_modulation(spreading_factor, bandwidth, coding_rate);

        self.set_rx_continuous();

        log::info!(
            "Radio reconfigured: freq={}Hz, SF={}, BW={}Hz, CR=4/{}, TX={}dBm",
            frequency,
            spreading_factor,
            bandwidth,
            coding_rate,
            tx_power
        );
    }

    /// Send one frame with RNode on-air framing: a header byte, and two
    /// packets for a frame over 254 bytes.
    pub(crate) fn send(&mut self, frame: &[u8]) -> std::io::Result<()> {
        // SAFETY: esp_random reads the hardware random number generator.
        #[allow(unsafe_code, reason = "the hardware RNG is a C call")]
        let random = unsafe { esp_idf_sys::esp_random() } as u8;
        let packets = airframe::packets(frame, random).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame exceeds RNode MTU")
        })?;
        for packet in packets {
            self.transmit(&packet)?;
        }
        Ok(())
    }

    /// Carrier detect, as upstream's `sx126x::dcd()`: a preamble or a valid
    /// header the radio is receiving. A preamble that brings no header
    /// within the preamble and header time is a false detection: as
    /// upstream, its flag is cleared and receive mode restarted, since the
    /// demodulator may stay locked on it and miss real packets. A header
    /// whose packet never completes within two full frames is dropped the
    /// same way.
    pub(crate) fn carrier_detected(&mut self) -> bool {
        let irq = self.get_irq_status();
        let now = std::time::Instant::now();
        let symbol_ms = modem::symbol_time_ms(self.spreading_factor, self.bandwidth);
        if irq & IRQ_HEADER_VALID != 0 {
            let since = *self.header_since.get_or_insert(now);
            let frame_ms = 2.0
                * rns_esp32::channel::packet_airtime_ms(
                    config::LORA_MTU as usize,
                    self.spreading_factor,
                    self.bandwidth,
                    8,
                    self.preamble,
                );
            if now.duration_since(since).as_secs_f64() * 1000.0 <= frame_ms {
                return true;
            }
            self.clear_irq(IRQ_CARRIER);
            self.header_since = None;
            self.preamble_since = None;
            self.set_rx_continuous();
            return false;
        }
        self.header_since = None;
        if irq & IRQ_PREAMBLE_DETECTED != 0 {
            let since = *self.preamble_since.get_or_insert(now);
            // Upstream's lora_preamble_time_ms + lora_header_time_ms: the
            // preamble, its sync symbols and the header's eight symbols.
            let window_ms = (self.preamble as f64 + 4.25 + 8.0) * symbol_ms;
            if now.duration_since(since).as_secs_f64() * 1000.0 <= window_ms {
                return true;
            }
            self.clear_irq(IRQ_PREAMBLE_DETECTED);
            self.set_rx_continuous();
        }
        self.preamble_since = None;
        false
    }

    /// Signal strength on the channel right now, in dBm (GetRssiInst).
    pub(crate) fn current_rssi(&mut self) -> i16 {
        let rssi = self.cmd_read(OPCODE_GET_RSSI_INST, &[], 1);
        -(rssi[0] as i16) / 2
    }

    /// RSSI (dBm) and raw SNR (quarter dB) of the last packet received; for
    /// a frame split over two packets, of its second, as upstream firmware.
    pub(crate) fn last_packet_stats(&self) -> (i16, i8) {
        self.last_packet_stats
    }

    /// A received frame, once all of its LoRa packets are in.
    pub(crate) fn receive(&mut self) -> Option<Vec<u8>> {
        let packet = self.try_receive()?;
        self.reassembler.feed(&packet)
    }

    /// Try to receive one LoRa packet. Returns Some(data) if RxDone, None otherwise.
    pub(crate) fn try_receive(&mut self) -> Option<Vec<u8>> {
        let irq = self.get_irq_status();

        if irq & IRQ_RX_DONE != 0 {
            // The packet is in: its carrier flags are done too.
            self.clear_irq(IRQ_RX_DONE | IRQ_CARRIER);
            self.preamble_since = None;
            self.header_since = None;

            if irq & IRQ_CRC_ERR != 0 {
                self.clear_irq(IRQ_CRC_ERR);
                log::warn!("LoRa RX CRC error, dropping");
                return None;
            }

            // Get RX buffer status: [payloadLen, rxStartBufferPointer]
            let status = self.cmd_read(OPCODE_GET_RX_BUFFER_STATUS, &[], 2);
            let len = status[0] as usize;
            let offset = status[1];

            if len == 0 || len > config::LORA_MTU as usize {
                log::warn!("LoRa RX invalid len={}", len);
                return None;
            }

            // Read buffer
            let data = self.cmd_read(OPCODE_READ_BUFFER, &[offset], len);
            // GetPacketStatus (LoRa): RssiPkt (-dBm * 2), SnrPkt (signed,
            // quarter dB), SignalRssiPkt.
            let status = self.cmd_read(OPCODE_GET_PACKET_STATUS, &[], 3);
            self.last_packet_stats = (-(status[0] as i16) / 2, status[1] as i8);
            Some(data)
        } else {
            if irq & IRQ_CRC_ERR != 0 {
                self.clear_irq(IRQ_CRC_ERR | IRQ_CARRIER);
                self.preamble_since = None;
                self.header_since = None;
                log::warn!("LoRa CRC error (no RxDone)");
            }
            if irq & IRQ_TIMEOUT != 0 {
                self.clear_irq(IRQ_TIMEOUT);
            }
            None
        }
    }
}

/// Shared radio handle.
pub(crate) type SharedRadio = Arc<Mutex<Radio>>;

/// Writer end: sends frames over LoRa.
pub(crate) struct LoRaWriter {
    radio: SharedRadio,
}

impl LoRaWriter {
    /// Whether a LoRa transmission is on the channel (preamble or header
    /// detected), for listen before talk.
    pub(crate) fn carrier_detected(&self) -> bool {
        self.radio.locked().carrier_detected()
    }

    pub(crate) fn send_frame(&mut self, data: &[u8]) -> std::io::Result<()> {
        let mut radio = self.radio.locked();
        let result = radio.send(data);
        // Return to RX after transmitting
        radio.set_rx_continuous();
        result
    }

    pub(crate) fn apply_config(&mut self, config: RadioConfig) {
        let mut radio = self.radio.locked();
        radio.reconfigure(
            config.frequency,
            config.bandwidth,
            config.spreading_factor,
            config.coding_rate,
            config.tx_power,
        );
    }
}

/// Initialize the SX1262 radio and return (SharedRadio, LoRaWriter).
///
/// The caller should spawn a reader thread using `reader_loop()`.
pub(crate) fn init(
    spi_driver: SpiDriver<'static>,
    cs: PinDriver<'static, Output>,
    rst: PinDriver<'static, Output>,
    busy: PinDriver<'static, Input>,
    fem_tx: Option<PinDriver<'static, Output>>,
) -> std::io::Result<(SharedRadio, LoRaWriter)> {
    let spi_config = spi::config::Config::new()
        .baudrate(Hertz(2_000_000))
        .data_mode(esp_idf_hal::spi::config::MODE_0);

    let spi_device = SpiDeviceDriver::new(spi_driver, Option::<AnyIOPin>::None, &spi_config)
        .map_err(|e| std::io::Error::other(format!("SPI init: {e}")))?;

    let mut radio = Radio {
        spi: spi_device,
        cs,
        rst,
        busy,
        reassembler: Reassembler::new(),
        last_packet_stats: (0, 0),
        spreading_factor: config::LORA_SPREADING_FACTOR,
        bandwidth: config::LORA_BANDWIDTH,
        preamble_since: None,
        header_since: None,
        preamble: modem::preamble_symbols(
            config::LORA_SPREADING_FACTOR,
            config::LORA_BANDWIDTH,
            config::LORA_CODING_RATE,
        ),
        fem_tx,
    };

    radio.reset();
    radio.configure();
    radio.set_rx_continuous();

    log::info!(
        "SX1262 initialized: freq={}Hz, SF={}, BW={}Hz, TX={}dBm",
        config::LORA_FREQUENCY,
        config::LORA_SPREADING_FACTOR,
        config::LORA_BANDWIDTH,
        config::LORA_TX_POWER
    );

    let shared = Arc::new(Mutex::new(radio));
    let writer = LoRaWriter {
        radio: shared.clone(),
    };

    Ok((shared, writer))
}

/// Reader loop: polls for received frames and sends them to the event channel.
/// Run this in a dedicated thread. Exits when `shutdown` is set to true and
/// returns the DIO1 pin to the caller for reuse in bridge mode.
pub(crate) fn reader_loop(
    radio: SharedRadio,
    tx: std::sync::mpsc::Sender<crate::driver::Event>,
    interface_id: rns_core::transport::types::InterfaceId,
    shutdown: Arc<AtomicBool>,
    mut dio1: PinDriver<'static, Input>,
) -> PinDriver<'static, Input> {
    log::info!("LoRa reader loop started");

    let notification = Notification::new();
    let notifier = notification.notifier();

    dio1.set_interrupt_type(InterruptType::PosEdge).ok();
    // SAFETY: the callback owns everything it uses (the notifier), and the
    // subscription is removed before this function returns the pin.
    #[allow(unsafe_code, reason = "a non-static GPIO interrupt subscription")]
    unsafe {
        dio1.subscribe_nonstatic(move || {
            let _ = notifier.notify(NonZeroU32::MIN);
        })
        .ok();
    }

    loop {
        if shutdown.load(Ordering::SeqCst) {
            log::info!("LoRa reader: shutdown requested, exiting");
            break;
        }

        let frame = {
            let mut r = radio.locked();
            r.receive()
        };

        if let Some(data) = frame {
            log::debug!("LoRa RX: {} bytes", data.len());
            if tx
                .send(crate::driver::Event::Frame { interface_id, data })
                .is_err()
            {
                log::warn!("LoRa reader: event channel closed, exiting");
                break;
            }
            continue;
        }

        if dio1.enable_interrupt().is_ok() {
            // Short, so a mode switch is not held up (see driver::SHUTDOWN_POLL_MS).
            let _ =
                notification.wait(TickType::new_millis(crate::driver::SHUTDOWN_POLL_MS).ticks());
        } else {
            thread::sleep(Duration::from_millis(10));
        }
    }

    let _ = dio1.unsubscribe();
    dio1
}
