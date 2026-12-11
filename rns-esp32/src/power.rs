//! Heltec battery math and RNode KISS telemetry frames.

use crate::protocol::{kiss_encode, CMD_STAT_BAT, CMD_STAT_TEMP};

pub const BAT_SAMPLE_WINDOW: usize = 7;
const BAT_V_MIN: f32 = 3.05;
const BAT_V_MAX: f32 = 4.0;
const BAT_V_FLOAT: f32 = 4.33;
const PMU_SCV_RESET_INTERVAL: u32 = 3;

/// RNode `CMD_STAT_BAT` state bytes.
pub const BATTERY_STATE_UNKNOWN: u8 = 0;
pub const BATTERY_STATE_DISCHARGING: u8 = 1;
pub const BATTERY_STATE_CHARGING: u8 = 2;
pub const BATTERY_STATE_CHARGED: u8 = 3;

/// Voltage scale factor: ADC count to volts (Heltec V3).
pub const ADC_SCALE_V3: f32 = 0.004_1;
/// Voltage scale factor: ADC count to volts (Heltec V4).
pub const ADC_SCALE_V4: f32 = 0.004_18;

/// Rolling battery estimate and charge-state trend (MicroReticulum Heltec path).
#[derive(Clone, Debug)]
pub struct BatteryTracker {
    scale: f32,
    voltage_samples: [f32; BAT_SAMPLE_WINDOW],
    percent_samples: [f32; BAT_SAMPLE_WINDOW],
    sample_count: u32,
    ready: bool,
    pub voltage: f32,
    pub percent: f32,
    pub state: u8,
    bat_delay_v: f32,
    bat_state_change_v: f32,
    bat_voltage_dropping: bool,
    pmu_sc: u32,
    pmu_charged_ascertain: u32,
}

impl BatteryTracker {
    pub fn new(scale: f32) -> Self {
        Self {
            scale,
            voltage_samples: [0.0; BAT_SAMPLE_WINDOW],
            percent_samples: [0.0; BAT_SAMPLE_WINDOW],
            sample_count: 0,
            ready: false,
            voltage: 0.0,
            percent: 0.0,
            state: BATTERY_STATE_UNKNOWN,
            bat_delay_v: 0.0,
            bat_state_change_v: 0.0,
            bat_voltage_dropping: false,
            pmu_sc: 0,
            pmu_charged_ascertain: 0,
        }
    }

    /// Push one 12-bit ADC reading (0–4095).
    pub fn push_adc_count(&mut self, raw: u16) {
        let measurement = f32::from(raw) * self.scale;
        self.push_voltage(measurement);
    }

    pub(crate) fn push_voltage(&mut self, measurement: f32) {
        let idx = (self.sample_count as usize) % BAT_SAMPLE_WINDOW;
        self.voltage_samples[idx] = measurement;
        let pct = ((measurement - BAT_V_MIN) / (BAT_V_MAX - BAT_V_MIN)) * 100.0;
        self.percent_samples[idx] = pct;

        self.sample_count = self.sample_count.saturating_add(1);
        if !self.ready && self.sample_count >= BAT_SAMPLE_WINDOW as u32 {
            self.ready = true;
        }
        if !self.ready {
            return;
        }

        self.voltage = self.voltage_samples.iter().sum::<f32>() / BAT_SAMPLE_WINDOW as f32;
        self.percent = self.percent_samples.iter().sum::<f32>() / BAT_SAMPLE_WINDOW as f32;
        self.percent = self.percent.clamp(0.0, 100.0);

        if self.bat_delay_v == 0.0 {
            self.bat_delay_v = self.voltage;
        }
        if self.bat_state_change_v == 0.0 {
            self.bat_state_change_v = self.voltage;
        }

        if self
            .sample_count
            .is_multiple_of(BAT_SAMPLE_WINDOW as u32)
        {
            self.pmu_sc = self.pmu_sc.wrapping_add(1);
            let bat_delay_diff = self.voltage - self.bat_state_change_v;

            if self.voltage < self.bat_delay_v && self.voltage < BAT_V_FLOAT {
                if !self.bat_voltage_dropping {
                    if bat_delay_diff < -0.008 {
                        self.bat_voltage_dropping = true;
                        self.bat_state_change_v = self.voltage;
                    }
                } else if self.pmu_sc.is_multiple_of(PMU_SCV_RESET_INTERVAL) {
                    self.bat_state_change_v = self.voltage;
                }
            } else if self.bat_voltage_dropping && bat_delay_diff > 0.01 {
                self.bat_voltage_dropping = false;
                self.bat_state_change_v = self.voltage;
            }

            self.bat_delay_v = self.voltage;
        }

        if self.bat_voltage_dropping && self.voltage < BAT_V_FLOAT {
            self.state = BATTERY_STATE_DISCHARGING;
            self.pmu_charged_ascertain = 0;
        } else {
            self.pmu_charged_ascertain = self.pmu_charged_ascertain.saturating_add(1);
            if self.pmu_charged_ascertain >= 8 {
                if self.percent < 100.0 {
                    self.state = BATTERY_STATE_CHARGING;
                } else {
                    self.state = BATTERY_STATE_CHARGED;
                }
            }
        }
    }

    pub fn ready(&self) -> bool {
        self.ready
    }

    pub fn percent_u8(&self) -> u8 {
        self.percent.round().clamp(0.0, 100.0) as u8
    }

    pub fn millivolts(&self) -> u16 {
        (self.voltage * 1000.0).round().clamp(0.0, 65_535.0) as u16
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NodeStatusReading {
    pub battery_state: u8,
    pub battery_percent: u8,
    pub temperature_c: Option<i16>,
    pub millivolts: u16,
}

impl NodeStatusReading {
    pub fn from_tracker(tracker: &BatteryTracker, temperature_c: Option<i16>) -> Option<Self> {
        if !tracker.ready() {
            return None;
        }
        Some(Self {
            battery_state: tracker.state,
            battery_percent: tracker.percent_u8(),
            temperature_c,
            millivolts: tracker.millivolts(),
        })
    }
}

/// KISS frames for `CMD_STAT_BAT` and optionally `CMD_STAT_TEMP`.
pub fn kiss_battery_temp_frames(reading: NodeStatusReading) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    out.push(kiss_encode(
        CMD_STAT_BAT,
        &[reading.battery_state, reading.battery_percent],
    ));
    if let Some(celsius) = reading.temperature_c {
        let wire = celsius.saturating_add(120);
        if (-30..=90).contains(&celsius) {
            out.push(kiss_encode(CMD_STAT_TEMP, &[wire as u8]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seven_samples_before_ready() {
        let mut t = BatteryTracker::new(ADC_SCALE_V4);
        for _ in 0..6 {
            t.push_adc_count(900);
            assert!(!t.ready());
        }
        t.push_adc_count(900);
        assert!(t.ready());
    }

    #[test]
    fn percent_maps_between_3_05_and_4_0_volts() {
        let mut t = BatteryTracker::new(ADC_SCALE_V4);
        let mid_volts = (BAT_V_MIN + BAT_V_MAX) / 2.0;
        let counts = [mid_volts / ADC_SCALE_V4; BAT_SAMPLE_WINDOW];
        for c in counts {
            t.push_adc_count(c.round() as u16);
        }
        assert!(t.percent > 48.0 && t.percent < 52.0);
    }

    #[test]
    fn falling_voltage_is_discharging() {
        let mut t = BatteryTracker::new(ADC_SCALE_V4);
        let high = 3.9_f32;
        let low = 3.5_f32;
        for _ in 0..4 {
            for _ in 0..BAT_SAMPLE_WINDOW {
                t.push_voltage(high);
            }
        }
        for _ in 0..4 {
            for _ in 0..BAT_SAMPLE_WINDOW {
                t.push_voltage(low);
            }
        }
        assert_eq!(t.state, BATTERY_STATE_DISCHARGING);
    }

    #[test]
    fn kiss_battery_bytes_match_state_and_percent() {
        let frames = kiss_battery_temp_frames(NodeStatusReading {
            battery_state: BATTERY_STATE_DISCHARGING,
            battery_percent: 91,
            temperature_c: Some(58),
            millivolts: 3850,
        });
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0], kiss_encode(CMD_STAT_BAT, &[1, 91]));
        assert_eq!(frames[1], kiss_encode(CMD_STAT_TEMP, &[178]));
    }
}
