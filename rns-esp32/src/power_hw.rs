//! Heltec ADC and ESP32-S3 temperature sampling (firmware only).

#![allow(
    unsafe_code,
    reason = "ESP-IDF ADC, GPIO, and temperature sensor C APIs"
)]

use std::sync::{Arc, Mutex};

use esp_idf_hal::delay::Ets;
use esp_idf_hal::gpio::PinDriver;
use esp_idf_sys::{
    adc_atten_t_ADC_ATTEN_DB_11, adc_channel_t_ADC_CHANNEL_0, adc_oneshot_chan_cfg_t,
    adc_oneshot_config_channel, adc_oneshot_new_unit, adc_oneshot_read, adc_oneshot_unit_handle_t,
    adc_oneshot_unit_init_cfg_t, adc_unit_t_ADC_UNIT_1, ESP_OK,
};

use crate::board::BOARD_BATTERY_ACTIVE;
use crate::power::{BatteryTracker, NodeStatusReading};

/// Time for the divider output to settle after GPIO37 switches it on.
const DIVIDER_SETTLE_US: u32 = 1_000;
/// ADC reads averaged into one battery sample.
const ADC_READS_PER_SAMPLE: u32 = 8;

#[derive(Debug)]
pub struct PowerState {
    pub tracker: BatteryTracker,
    pub reading: Option<NodeStatusReading>,
}

impl Default for PowerState {
    fn default() -> Self {
        Self {
            tracker: BatteryTracker::new(BOARD_BATTERY_ACTIVE.adc_scale),
            reading: None,
        }
    }
}

impl PowerState {
    pub fn new() -> Self {
        Self::default()
    }
}

pub struct PowerService {
    pub state: PowerState,
    pub sampler: Option<HeltecPowerSampler>,
}

impl PowerService {
    pub fn new(sampler: Option<HeltecPowerSampler>) -> Self {
        Self {
            state: PowerState::new(),
            sampler,
        }
    }

    pub fn sample(&mut self) {
        if let Some(sampler) = self.sampler.as_mut() {
            sampler.sample(&mut self.state);
        }
    }
}

pub type SharedPower = Arc<Mutex<PowerService>>;

#[allow(
    clippy::arc_with_non_send_sync,
    reason = "GPIO/ADC sampler is only touched from the bridge loop; Arc shares setup with mode branches"
)]
pub fn shared_power(sampler: Option<HeltecPowerSampler>) -> SharedPower {
    Arc::new(Mutex::new(PowerService::new(sampler)))
}

pub struct HeltecPowerSampler {
    adc: adc_oneshot_unit_handle_t,
    ctrl: PinDriver<'static, esp_idf_hal::gpio::Output>,
    ctrl_active_high: bool,
    temp_sensor: Option<TempSensor>,
}

struct TempSensor {
    #[allow(dead_code, reason = "handle must stay installed for the sensor")]
    _handle: esp_idf_sys::temperature_sensor_handle_t,
}

impl HeltecPowerSampler {
    pub fn new(
        mut ctrl: PinDriver<'static, esp_idf_hal::gpio::Output>,
        ctrl_active_high: bool,
    ) -> Self {
        let adc = install_adc();
        let temp_sensor = install_temp_sensor();
        set_divider_enabled(&mut ctrl, false, ctrl_active_high);
        Self {
            adc,
            ctrl,
            ctrl_active_high,
            temp_sensor,
        }
    }

    pub fn sample(&mut self, state: &mut PowerState) {
        set_divider_enabled(&mut self.ctrl, true, self.ctrl_active_high);
        // Let the divider output settle before sampling it.
        Ets::delay_us(DIVIDER_SETTLE_US);
        let raw = read_adc_average(self.adc);
        set_divider_enabled(&mut self.ctrl, false, self.ctrl_active_high);
        if let Some(raw) = raw {
            state.tracker.push_adc_count(raw);
        }

        let temp_c = self.read_temperature_c();
        state.reading = NodeStatusReading::from_tracker(&state.tracker, temp_c);
    }
}

fn install_adc() -> adc_oneshot_unit_handle_t {
    let mut handle = core::ptr::null_mut();
    let unit_cfg = adc_oneshot_unit_init_cfg_t {
        unit_id: adc_unit_t_ADC_UNIT_1,
        ..Default::default()
    };
    // SAFETY: ESP-IDF ADC oneshot API.
    let err = unsafe { adc_oneshot_new_unit(&unit_cfg, &mut handle) };
    assert_eq!(err, ESP_OK, "adc_oneshot_new_unit failed: {err}");

    let chan_cfg = adc_oneshot_chan_cfg_t {
        atten: adc_atten_t_ADC_ATTEN_DB_11,
        bitwidth: esp_idf_sys::adc_bitwidth_t_ADC_BITWIDTH_12,
    };
    // SAFETY: `handle` is a valid oneshot unit from `adc_oneshot_new_unit`.
    let err = unsafe { adc_oneshot_config_channel(handle, adc_channel_t_ADC_CHANNEL_0, &chan_cfg) };
    assert_eq!(err, ESP_OK, "adc_oneshot_config_channel failed: {err}");
    handle
}

fn read_adc(handle: adc_oneshot_unit_handle_t) -> Option<u16> {
    let mut raw = 0_i32;
    // SAFETY: channel was configured at install.
    let err = unsafe { adc_oneshot_read(handle, adc_channel_t_ADC_CHANNEL_0, &mut raw) };
    (err == ESP_OK).then(|| raw.clamp(0, 4095) as u16)
}

/// Mean of several reads, ignoring failed ones; `None` if all failed.
fn read_adc_average(handle: adc_oneshot_unit_handle_t) -> Option<u16> {
    let mut sum = 0_u32;
    let mut count = 0_u32;
    for _ in 0..ADC_READS_PER_SAMPLE {
        if let Some(raw) = read_adc(handle) {
            sum += u32::from(raw);
            count += 1;
        }
    }
    (count > 0).then(|| (sum / count) as u16)
}

fn set_divider_enabled(
    ctrl: &mut PinDriver<'static, esp_idf_hal::gpio::Output>,
    on: bool,
    active_high: bool,
) {
    let level = on == active_high;
    if level {
        let _ = ctrl.set_high();
    } else {
        let _ = ctrl.set_low();
    }
}

impl HeltecPowerSampler {
    fn read_temperature_c(&self) -> Option<i16> {
        let sensor = self.temp_sensor.as_ref()?;
        let mut celsius = 0.0_f32;
        // SAFETY: handle comes from `temperature_sensor_install`.
        let err =
            unsafe { esp_idf_sys::temperature_sensor_get_celsius(sensor._handle, &mut celsius) };
        if err != ESP_OK {
            return None;
        }
        let rounded = celsius.round() as i16;
        (-30..=90).contains(&rounded).then_some(rounded)
    }
}

fn install_temp_sensor() -> Option<TempSensor> {
    let mut handle = core::ptr::null_mut();
    let config = esp_idf_sys::temperature_sensor_config_t {
        range_min: -10,
        range_max: 80,
        ..Default::default()
    };
    // SAFETY: ESP-IDF temperature sensor API.
    let err = unsafe { esp_idf_sys::temperature_sensor_install(&config, &mut handle) };
    if err != ESP_OK {
        log::warn!("temperature_sensor_install failed: {err}");
        return None;
    }
    // SAFETY: `handle` is valid after a successful `temperature_sensor_install`.
    let err = unsafe { esp_idf_sys::temperature_sensor_enable(handle) };
    if err != ESP_OK {
        log::warn!("temperature_sensor_enable failed: {err}");
        return None;
    }
    Some(TempSensor { _handle: handle })
}

/// Call about once per second from the driver or bridge loop.
pub fn tick_power_sample(power: &SharedPower) {
    if let Ok(mut guard) = power.lock() {
        guard.sample();
    }
}

pub fn latest_reading(power: &SharedPower) -> Option<NodeStatusReading> {
    power.lock().ok()?.state.reading
}
