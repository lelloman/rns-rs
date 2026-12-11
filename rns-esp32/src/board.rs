#![allow(
    dead_code,
    reason = "shared with the library; the firmware binary includes this module privately and uses only part of it"
)]

//! Heltec WiFi LoRa 32 board profiles (V3 default, V4.2 GC1109, V4.3.1 KCT8103L).

/// GPIO lines for an external front-end module (FEM) on Heltec V4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardFem {
    /// FEM LDO enable (GPIO7 on V4); held high while the radio is in use.
    pub ldo: Option<i32>,
    /// FEM chip select / enable (GPIO2 on V4); held high while the radio is in use.
    pub csd: Option<i32>,
    /// Extra FEM GPIO driven high only during TX: GPIO46 (GC1109 PA) or GPIO5
    /// (KCT8103L CTX). Low during RX so the LNA stays in circuit.
    pub tx_enable: Option<i32>,
}

/// Battery volts per raw ADC count on Heltec V3 (12-bit, 11 dB attenuation).
pub const ADC_SCALE_V3: f32 = 0.004_1;
/// Battery volts per raw ADC count on Heltec V4 (12-bit, 11 dB attenuation).
pub const ADC_SCALE_V4: f32 = 0.004_18;

/// GPIO lines for the Heltec battery voltage divider.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BoardBattery {
    pub sense: i32,
    pub ctrl: i32,
    /// Volts per ADC count (12-bit, 11 dB attenuation).
    pub adc_scale: f32,
}

/// Heltec V3/V4 battery sense on GPIO1, divider enable on GPIO37.
pub const BOARD_BATTERY_HELTEC: BoardBattery = BoardBattery {
    sense: 1,
    ctrl: 37,
    adc_scale: ADC_SCALE_V3,
};

#[cfg(any(feature = "board-v4-gc1109", feature = "board-v4-kct8103l"))]
pub const BOARD_BATTERY_ACTIVE: BoardBattery = BoardBattery {
    sense: 1,
    ctrl: 37,
    adc_scale: ADC_SCALE_V4,
};

#[cfg(not(any(feature = "board-v4-gc1109", feature = "board-v4-kct8103l")))]
pub const BOARD_BATTERY_ACTIVE: BoardBattery = BOARD_BATTERY_HELTEC;

/// Heltec WiFi LoRa 32 V3: SX1262 is wired directly; no external FEM GPIOs.
pub const BOARD_V3: BoardFem = BoardFem {
    ldo: None,
    csd: None,
    tx_enable: None,
};

/// Heltec WiFi LoRa 32 V4.2 with GC1109 front-end.
pub const BOARD_V4_GC1109: BoardFem = BoardFem {
    ldo: Some(7),
    csd: Some(2),
    tx_enable: Some(46),
};

/// Heltec WiFi LoRa 32 V4.3.1 with KCT8103L front-end.
pub const BOARD_V4_KCT8103L: BoardFem = BoardFem {
    ldo: Some(7),
    csd: Some(2),
    tx_enable: Some(5),
};

/// Standalone-mode default SX1262 TX power (dBm) before `RNS_ESP32_LORA_TXPOWER`.
pub const STANDALONE_DEFAULT_TX_POWER_V3: i8 = 14;
/// V4 boards use an external PA; a lower chip level avoids excessive ERP.
pub const STANDALONE_DEFAULT_TX_POWER_V4: i8 = 5;

#[cfg(all(feature = "board-v4-gc1109", feature = "board-v4-kct8103l"))]
compile_error!("features `board-v4-gc1109` and `board-v4-kct8103l` cannot be enabled together");

/// Front-end GPIO map selected at firmware build time.
pub fn board_fem() -> &'static BoardFem {
    #[cfg(feature = "board-v4-gc1109")]
    {
        &BOARD_V4_GC1109
    }
    #[cfg(feature = "board-v4-kct8103l")]
    {
        &BOARD_V4_KCT8103L
    }
    #[cfg(not(any(feature = "board-v4-gc1109", feature = "board-v4-kct8103l")))]
    {
        &BOARD_V3
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v3_has_no_fem_pins() {
        assert_eq!(BOARD_V3.ldo, None);
        assert_eq!(BOARD_V3.csd, None);
        assert_eq!(BOARD_V3.tx_enable, None);
    }

    #[test]
    fn gc1109_tx_enable_is_gpio46() {
        assert_eq!(BOARD_V4_GC1109.tx_enable, Some(46));
        assert_eq!(BOARD_V4_GC1109.ldo, Some(7));
        assert_eq!(BOARD_V4_GC1109.csd, Some(2));
    }

    #[test]
    fn kct8103l_tx_enable_is_gpio5() {
        assert_eq!(BOARD_V4_KCT8103L.tx_enable, Some(5));
    }

    #[test]
    fn standalone_default_tx_power_by_board_generation() {
        assert_eq!(STANDALONE_DEFAULT_TX_POWER_V3, 14);
        assert_eq!(STANDALONE_DEFAULT_TX_POWER_V4, 5);
    }

    #[test]
    fn default_board_profile_is_v3() {
        assert_eq!(board_fem(), &BOARD_V3);
    }
}
