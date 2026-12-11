//! Battery estimate and RNode KISS telemetry frames.
//!
//! The estimate is built from the divider voltage alone: an exponential
//! average of the readings, a state-of-charge table for a single Li-ion cell,
//! and the direction the average has moved over the last few minutes.

use crate::protocol::{kiss_encode, CMD_STAT_BAT, CMD_STAT_TEMP};

/// RNode `CMD_STAT_BAT` state bytes.
pub const BATTERY_STATE_UNKNOWN: u8 = 0;
pub const BATTERY_STATE_DISCHARGING: u8 = 1;
pub const BATTERY_STATE_CHARGING: u8 = 2;
pub const BATTERY_STATE_CHARGED: u8 = 3;

/// Readings taken before the first estimate is reported.
const WARMUP_READINGS: u32 = 10;
/// Weight of a new reading in the voltage average.
const SMOOTHING: f32 = 1.0 / 16.0;
/// Below this average the divider is not seeing a cell.
const ABSENT_BELOW_V: f32 = 2.5;
/// Above this average the divider sees the charger output, not a cell.
const ABSENT_ABOVE_V: f32 = 4.45;
/// Average step between consecutive readings above which the voltage is the
/// charger hunting with no cell attached rather than a cell.
const ABSENT_JITTER_V: f32 = 0.12;
/// Readings between two entries of the trend history (about 30 s at 1 Hz).
const TREND_INTERVAL: u32 = 30;
/// Trend history length: 11 entries cover about five minutes.
const TREND_LEN: usize = 11;
/// Entries needed before the trend is used.
const TREND_MIN_LEN: usize = 3;
/// Change of the average across the trend history that counts as a trend.
const TREND_THRESHOLD_V: f32 = 0.010;
/// With a flat voltage at or above this, the charger is holding a full cell.
const FULL_V: f32 = 4.15;

/// Resting voltage to state of charge for a single Li-ion / LiPo cell,
/// interpolated linearly between points.
const CHARGE_CURVE: [(f32, f32); 10] = [
    (3.30, 0.0),
    (3.50, 5.0),
    (3.65, 15.0),
    (3.72, 30.0),
    (3.78, 45.0),
    (3.85, 60.0),
    (3.95, 75.0),
    (4.05, 88.0),
    (4.15, 97.0),
    (4.20, 100.0),
];

/// Percentage for an average cell voltage.
fn charge_percent(volts: f32) -> f32 {
    let (first_v, first_pct) = CHARGE_CURVE[0];
    if volts <= first_v {
        return first_pct;
    }
    for pair in CHARGE_CURVE.windows(2) {
        let (lo_v, lo_pct) = pair[0];
        let (hi_v, hi_pct) = pair[1];
        if volts <= hi_v {
            return lo_pct + (volts - lo_v) / (hi_v - lo_v) * (hi_pct - lo_pct);
        }
    }
    100.0
}

/// Battery estimate fed with one divider reading about once a second.
#[derive(Clone, Debug)]
pub struct BatteryTracker {
    /// Volts per raw ADC count.
    scale: f32,
    readings: u32,
    average_v: f32,
    last_v: f32,
    jitter_v: f32,
    trend: [f32; TREND_LEN],
    trend_len: usize,
    state: u8,
}

impl BatteryTracker {
    pub fn new(scale: f32) -> Self {
        Self {
            scale,
            readings: 0,
            average_v: 0.0,
            last_v: 0.0,
            jitter_v: 0.0,
            trend: [0.0; TREND_LEN],
            trend_len: 0,
            state: BATTERY_STATE_UNKNOWN,
        }
    }

    /// Push one raw 12-bit ADC reading.
    pub fn push_adc_count(&mut self, raw: u16) {
        self.push_voltage(f32::from(raw) * self.scale);
    }

    pub(crate) fn push_voltage(&mut self, volts: f32) {
        if self.readings == 0 {
            self.average_v = volts;
        } else {
            self.average_v += (volts - self.average_v) * SMOOTHING;
            self.jitter_v += ((volts - self.last_v).abs() - self.jitter_v) * SMOOTHING;
        }
        self.last_v = volts;
        self.readings = self.readings.saturating_add(1);

        if self.readings.is_multiple_of(TREND_INTERVAL) {
            if self.trend_len == TREND_LEN {
                self.trend.copy_within(1.., 0);
                self.trend_len -= 1;
            }
            self.trend[self.trend_len] = self.average_v;
            self.trend_len += 1;
            self.update_state();
        }
    }

    fn update_state(&mut self) {
        if !self.present() {
            self.state = BATTERY_STATE_UNKNOWN;
            return;
        }
        if self.trend_len < TREND_MIN_LEN {
            return;
        }
        let change = self.trend[self.trend_len - 1] - self.trend[0];
        self.state = if change > TREND_THRESHOLD_V {
            BATTERY_STATE_CHARGING
        } else if change < -TREND_THRESHOLD_V || self.average_v < FULL_V {
            // A charger raises the voltage faster than any load lowers it, so
            // a flat voltage short of full means a light load, not charging.
            BATTERY_STATE_DISCHARGING
        } else {
            BATTERY_STATE_CHARGED
        };
    }

    pub fn ready(&self) -> bool {
        self.readings >= WARMUP_READINGS
    }

    /// Whether the readings look like a cell is attached.
    pub fn present(&self) -> bool {
        self.ready()
            && (ABSENT_BELOW_V..=ABSENT_ABOVE_V).contains(&self.average_v)
            && self.jitter_v < ABSENT_JITTER_V
    }

    /// RNode battery state byte; unknown while no cell is detected.
    pub fn state(&self) -> u8 {
        if self.present() {
            self.state
        } else {
            BATTERY_STATE_UNKNOWN
        }
    }

    pub fn percent_u8(&self) -> u8 {
        if !self.present() {
            return 0;
        }
        charge_percent(self.average_v).round().clamp(0.0, 100.0) as u8
    }

    pub fn millivolts(&self) -> u16 {
        (self.average_v * 1000.0).round().clamp(0.0, 65_535.0) as u16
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
            battery_state: tracker.state(),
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

    fn feed(tracker: &mut BatteryTracker, volts: f32, readings: u32) {
        for _ in 0..readings {
            tracker.push_voltage(volts);
        }
    }

    /// Feed a linear ramp from `from` to `to`.
    fn ramp(tracker: &mut BatteryTracker, from: f32, to: f32, readings: u32) {
        for i in 0..readings {
            tracker.push_voltage(from + (to - from) * i as f32 / readings as f32);
        }
    }

    #[test]
    fn not_ready_during_warmup() {
        let mut t = BatteryTracker::new(0.001);
        for _ in 0..WARMUP_READINGS - 1 {
            t.push_adc_count(3800);
            assert!(!t.ready());
        }
        t.push_adc_count(3800);
        assert!(t.ready());
        assert!((t.millivolts() as i32 - 3800).abs() <= 1);
    }

    #[test]
    fn percent_follows_the_charge_curve() {
        assert_eq!(charge_percent(3.0), 0.0);
        assert_eq!(charge_percent(4.3), 100.0);
        assert!((charge_percent(3.75) - 37.5).abs() < 0.01);
        let mut t = BatteryTracker::new(1.0);
        feed(&mut t, 3.85, 20);
        assert_eq!(t.percent_u8(), 60);
    }

    #[test]
    fn state_unknown_until_trend_history_fills() {
        let mut t = BatteryTracker::new(1.0);
        feed(&mut t, 3.8, TREND_INTERVAL * (TREND_MIN_LEN as u32 - 1));
        assert_eq!(t.state(), BATTERY_STATE_UNKNOWN);
        feed(&mut t, 3.8, TREND_INTERVAL);
        assert_ne!(t.state(), BATTERY_STATE_UNKNOWN);
    }

    #[test]
    fn falling_voltage_is_discharging() {
        let mut t = BatteryTracker::new(1.0);
        ramp(&mut t, 4.0, 3.9, 300);
        assert_eq!(t.state(), BATTERY_STATE_DISCHARGING);
    }

    #[test]
    fn flat_voltage_below_full_is_discharging() {
        let mut t = BatteryTracker::new(1.0);
        feed(&mut t, 3.8, 300);
        assert_eq!(t.state(), BATTERY_STATE_DISCHARGING);
    }

    #[test]
    fn rising_voltage_is_charging() {
        let mut t = BatteryTracker::new(1.0);
        ramp(&mut t, 3.7, 3.8, 300);
        assert_eq!(t.state(), BATTERY_STATE_CHARGING);
    }

    #[test]
    fn flat_full_voltage_is_charged() {
        let mut t = BatteryTracker::new(1.0);
        feed(&mut t, 4.18, 300);
        assert_eq!(t.state(), BATTERY_STATE_CHARGED);
        assert!(t.percent_u8() >= 98);
    }

    #[test]
    fn no_cell_reports_unknown_and_zero() {
        // Divider reads near ground.
        let mut t = BatteryTracker::new(1.0);
        feed(&mut t, 0.1, 300);
        assert!(!t.present());
        assert_eq!(t.state(), BATTERY_STATE_UNKNOWN);
        assert_eq!(t.percent_u8(), 0);

        // Charger output above any cell voltage.
        let mut t = BatteryTracker::new(1.0);
        feed(&mut t, 4.6, 300);
        assert!(!t.present());

        // Charger hunting between float and cut-off with nothing to charge.
        let mut t = BatteryTracker::new(1.0);
        for i in 0..300 {
            t.push_voltage(if i % 2 == 0 { 4.2 } else { 3.6 });
        }
        assert!(!t.present());
        assert_eq!(t.state(), BATTERY_STATE_UNKNOWN);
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
