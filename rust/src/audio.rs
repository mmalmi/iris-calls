//! Pure, zero-allocation voice dynamics processor (high-pass + adaptive noise-floor VAD
//! + upward/downward voice compressor + soft-knee peak limiter) shared across Rust and
//! TypeScript (`@iris/calls/audio`).

use serde::{Deserialize, Serialize};

/// Configuration for [`VoiceCompressor`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoiceCompressorConfig {
    /// Sample rate in Hz (default `48_000`, clamped to `8_000..=192_000`).
    pub sample_rate: u32,
    /// When `false`, PCM samples pass through bit-identically while RMS and adaptive VAD still run.
    pub enabled: bool,
    /// First-order high-pass filter cutoff in Hz to remove DC offset and low rumble (default `80.0`).
    pub high_pass_hz: f32,
    /// Target speech RMS linear amplitude (`0.16` ≈ `-16 dBFS`).
    pub target_rms: f32,
    /// Downward compression ratio above `target_rms` (default `4.0` = 4:1).
    pub ratio: f32,
    /// Maximum upward gain in dB for quiet voices (default `18.0` dB ≈ `7.94x`).
    pub max_boost_db: f32,
    /// Minimum gain in dB for loud peaks/shouts (default `-12.0` dB ≈ `0.25x`).
    pub min_gain_db: f32,
    /// Gain-reduction attack time constant in milliseconds (default `12.0`).
    pub attack_ms: f32,
    /// Gain-increase release time constant in milliseconds (default `220.0`).
    pub release_ms: f32,
    /// Slow idle return time constant toward unity gain during silence in milliseconds (default `900.0`).
    pub idle_release_ms: f32,
    /// Absolute minimum RMS speech gate floor (`0.0025` ≈ `-52 dBFS`).
    pub speech_gate_rms: f32,
    /// Adaptive noise floor multiplier for speech gating and VAD (default `2.2`).
    pub noise_gate_multiplier: f32,
    /// Voice-activity hangover window in milliseconds across inter-word gaps (default `340.0`).
    pub vad_hangover_ms: f32,
    /// Soft-knee peak limiter ceiling in linear amplitude (`0.90` ≈ `-0.9 dBFS`).
    pub ceiling: f32,
}

impl Default for VoiceCompressorConfig {
    fn default() -> Self {
        Self {
            sample_rate: 48_000,
            enabled: true,
            high_pass_hz: 80.0,
            target_rms: 0.16,
            ratio: 4.0,
            max_boost_db: 18.0,
            min_gain_db: -12.0,
            attack_ms: 12.0,
            release_ms: 220.0,
            idle_release_ms: 900.0,
            speech_gate_rms: 0.0025,
            noise_gate_multiplier: 2.2,
            vad_hangover_ms: 340.0,
            ceiling: 0.90,
        }
    }
}

/// Telemetry returned for each processed mono PCM frame.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoiceFrameStats {
    /// RMS of the high-passed input frame before dynamics gain.
    pub input_rms: f32,
    /// RMS of the output frame after dynamics/limiting (equals raw input RMS when bypassed).
    pub output_rms: f32,
    /// Applied gain at the end of the frame in dB (`0.0` when bypassed).
    pub gain_db: f32,
    /// True when the adaptive noise-floor gate + hangover considers speech active.
    pub voice_active: bool,
    /// Current adaptive background noise floor estimate (linear RMS).
    pub noise_floor: f32,
}

#[inline]
fn db_to_linear(db: f32) -> f32 {
    10.0_f32.powf(db / 20.0)
}

#[inline]
fn linear_to_db(lin: f32) -> f32 {
    20.0 * lin.max(1e-6).log10()
}

#[inline]
fn coeff_for_ms(ms: f32, sample_rate: f32) -> f32 {
    let sec = (ms.max(0.5)) * 0.001;
    (-1.0 / (sec * sample_rate)).exp()
}

#[inline]
fn soft_limit(sample: f32, ceiling: f32) -> f32 {
    let ceiling = ceiling.clamp(0.1, 0.999);
    let knee = ceiling * 0.8;
    let abs = sample.abs();
    if abs <= knee {
        return sample;
    }
    let headroom = (ceiling - knee).max(1e-4);
    let limited = knee + headroom * ((abs - knee) / headroom).tanh();
    if sample < 0.0 { -limited } else { limited }
}

/// Real-time mono voice leveler, compressor, soft-knee limiter, and adaptive noise-floor VAD.
#[derive(Debug, Clone)]
pub struct VoiceCompressor {
    config: VoiceCompressorConfig,
    sample_rate: f32,
    hp_alpha: f32,
    hp_prev_in: f32,
    hp_prev_out: f32,
    attack_coeff: f32,
    peak_attack_coeff: f32,
    release_coeff: f32,
    idle_coeff: f32,
    max_boost_lin: f32,
    min_gain_lin: f32,
    gain: f32,
    noise_floor: f32,
    hangover_samples: f32,
    vad_hold_samples: f32,
}

impl VoiceCompressor {
    pub fn new(mut config: VoiceCompressorConfig) -> Self {
        config.sample_rate = config.sample_rate.clamp(8_000, 192_000);
        config.high_pass_hz = config.high_pass_hz.clamp(0.0, 400.0);
        config.target_rms = config.target_rms.clamp(0.02, 0.5);
        config.ratio = config.ratio.clamp(1.0, 20.0);
        config.max_boost_db = config.max_boost_db.clamp(0.0, 30.0);
        config.min_gain_db = config.min_gain_db.clamp(-30.0, 0.0);
        config.speech_gate_rms = config.speech_gate_rms.clamp(0.0005, 0.1);
        config.noise_gate_multiplier = config.noise_gate_multiplier.clamp(1.1, 8.0);
        config.vad_hangover_ms = config.vad_hangover_ms.clamp(0.0, 2_000.0);
        config.ceiling = config.ceiling.clamp(0.2, 0.99);

        let sample_rate = config.sample_rate as f32;
        let hp_alpha = if config.high_pass_hz > 0.0 {
            1.0 / (1.0 + (std::f32::consts::TAU * config.high_pass_hz) / sample_rate)
        } else {
            1.0
        };
        Self {
            sample_rate,
            hp_alpha,
            hp_prev_in: 0.0,
            hp_prev_out: 0.0,
            attack_coeff: coeff_for_ms(config.attack_ms, sample_rate),
            peak_attack_coeff: coeff_for_ms(2.0, sample_rate),
            release_coeff: coeff_for_ms(config.release_ms, sample_rate),
            idle_coeff: coeff_for_ms(config.idle_release_ms, sample_rate),
            max_boost_lin: db_to_linear(config.max_boost_db),
            min_gain_lin: db_to_linear(config.min_gain_db),
            gain: 1.0,
            noise_floor: 0.001,
            hangover_samples: (config.vad_hangover_ms * 0.001) * sample_rate,
            vad_hold_samples: 0.0,
            config,
        }
    }

    pub fn config(&self) -> VoiceCompressorConfig {
        self.config
    }

    pub fn enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        if self.config.enabled != enabled {
            self.config.enabled = enabled;
            if !enabled {
                self.gain = 1.0;
            }
        }
    }

    pub fn reset(&mut self) {
        self.hp_prev_in = 0.0;
        self.hp_prev_out = 0.0;
        self.gain = 1.0;
        self.noise_floor = 0.001;
        self.vad_hold_samples = 0.0;
    }

    /// Process a mono f32 PCM frame in place without allocating.
    ///
    /// When `enabled == false`, `samples` are never modified (bit-exact bypass),
    /// while `input_rms`, `output_rms`, `noise_floor`, and `voice_active` are still computed.
    pub fn process_in_place(&mut self, samples: &mut [f32]) -> VoiceFrameStats {
        let len = samples.len();
        if len == 0 {
            return VoiceFrameStats {
                input_rms: 0.0,
                output_rms: 0.0,
                gain_db: if self.config.enabled {
                    linear_to_db(self.gain)
                } else {
                    0.0
                },
                voice_active: self.vad_hold_samples > 0.0,
                noise_floor: self.noise_floor,
            };
        }

        // Pass 1: 1st-order high-pass filter and input speech-band RMS.
        // In bypass mode we keep `samples` untouched and compute raw output RMS separately.
        let use_hpf = self.config.high_pass_hz > 0.0;
        let enabled = self.config.enabled;
        let mut hp_sum_sq = 0.0_f64;
        let mut raw_sum_sq = 0.0_f64;
        for sample in samples.iter_mut() {
            let raw = if sample.is_finite() { *sample } else { 0.0 };
            let filtered = if use_hpf {
                let y = self.hp_alpha * (self.hp_prev_out + raw - self.hp_prev_in);
                self.hp_prev_in = raw;
                self.hp_prev_out = y;
                y
            } else {
                raw
            };
            hp_sum_sq += (filtered as f64) * (filtered as f64);
            if enabled {
                *sample = filtered;
            } else {
                raw_sum_sq += (raw as f64) * (raw as f64);
            }
        }
        let input_rms = (hp_sum_sq / len as f64).sqrt() as f32;

        // Pass 2: Adaptive noise-floor tracking and speech gate / VAD with hangover.
        let frame_sec = (len as f32 / self.sample_rate).max(0.001);
        let frames_equiv = (frame_sec / 0.02).clamp(0.1, 4.0);
        if input_rms < self.noise_floor {
            let decay = 0.82_f32.powf(frames_equiv);
            self.noise_floor = self.noise_floor * decay + input_rms * (1.0 - decay);
        } else if input_rms <= self.noise_floor * self.config.noise_gate_multiplier {
            let rise = 0.985_f32.powf(frames_equiv);
            self.noise_floor =
                (self.noise_floor * rise + input_rms * (1.0 - rise)).min(0.015);
        } else if input_rms < 0.025 {
            // Very slow upward tracking in the fan/hum band so steady ambient noise adapts
            // without cutting off sustained soft speech.
            let slow = 0.9985_f32.powf(frames_equiv);
            self.noise_floor =
                (self.noise_floor * slow + input_rms * (1.0 - slow)).min(0.012);
        }
        self.noise_floor = self.noise_floor.clamp(0.0001, 0.015);

        let gate_threshold = self
            .config
            .speech_gate_rms
            .max(self.noise_floor * self.config.noise_gate_multiplier);
        let speech_detected = input_rms >= gate_threshold;
        if speech_detected {
            self.vad_hold_samples = self.hangover_samples;
        } else {
            self.vad_hold_samples = (self.vad_hold_samples - len as f32).max(0.0);
        }
        let voice_active = speech_detected || self.vad_hold_samples > 0.0;

        if !enabled {
            let raw_rms = (raw_sum_sq / len as f64).sqrt() as f32;
            return VoiceFrameStats {
                input_rms,
                output_rms: raw_rms,
                gain_db: 0.0,
                voice_active,
                noise_floor: self.noise_floor,
            };
        }

        // Pass 3: Target gain (upward leveling for quiet speech, downward compression above target,
        // hold during hangover, gentle idle drift back to unity during silence).
        let (target_gain, use_idle_coeff) = if speech_detected {
            let desired = if input_rms <= self.config.target_rms {
                (self.config.target_rms / input_rms.max(1e-5)).min(self.max_boost_lin)
            } else {
                let exponent = 1.0 - (1.0 / self.config.ratio);
                (self.config.target_rms / input_rms)
                    .powf(exponent)
                    .max(self.min_gain_lin)
            };
            (desired.clamp(self.min_gain_lin, self.max_boost_lin), false)
        } else if voice_active {
            // Hold current gain through short inter-word hangover so syllables stay even.
            (self.gain, false)
        } else {
            (1.0, true)
        };

        // Pass 4: Smooth per-sample envelope + fast peak guard + soft-knee limiter.
        let ceiling = self.config.ceiling;
        let mut gain = self.gain;
        let mut out_sum_sq = 0.0_f64;
        for sample in samples.iter_mut() {
            let x = *sample;
            let abs_x = x.abs();
            let mut step_target = target_gain;
            let mut coeff = if step_target < gain {
                self.attack_coeff
            } else if use_idle_coeff {
                self.idle_coeff
            } else {
                self.release_coeff
            };
            if abs_x * gain > ceiling {
                let peak_target = (ceiling / abs_x.max(1e-5)).max(self.min_gain_lin);
                if peak_target < step_target {
                    step_target = peak_target;
                    coeff = self.peak_attack_coeff;
                }
            }
            gain = coeff * gain + (1.0 - coeff) * step_target;
            let y = soft_limit(x * gain, ceiling);
            *sample = y;
            out_sum_sq += (y as f64) * (y as f64);
        }
        self.gain = gain;

        VoiceFrameStats {
            input_rms,
            output_rms: (out_sum_sq / len as f64).sqrt() as f32,
            gain_db: linear_to_db(gain),
            voice_active,
            noise_floor: self.noise_floor,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sine_frame(amp: f32, freq_hz: f32, sample_rate: u32, len: usize, phase_start: usize) -> Vec<f32> {
        let sr = sample_rate as f32;
        (0..len)
            .map(|i| {
                let t = (phase_start + i) as f32 / sr;
                amp * (std::f32::consts::TAU * freq_hz * t).sin()
            })
            .collect()
    }

    #[test]
    fn boosts_quiet_speech_without_pumping_silence_and_limits_shouts() {
        let mut comp = VoiceCompressor::new(VoiceCompressorConfig::default());

        // 1. Quiet ambient room noise stays ungated and unboosted (~0 dB).
        let mut last_noise = None;
        for i in 0..30 {
            let mut noise = sine_frame(0.0008, 300.0, 48_000, 960, i * 960);
            last_noise = Some(comp.process_in_place(&mut noise));
        }
        let noise_stats = last_noise.unwrap();
        assert!(!noise_stats.voice_active, "ambient room noise must not trigger VAD");
        assert!(noise_stats.gain_db.abs() < 0.5, "ambient room noise must not be boosted: {noise_stats:?}");
        assert!(noise_stats.output_rms < 0.0015);

        // 2. Quiet speaker (~0.02 peak / ~0.014 RMS, -37 dBFS) gets lifted smoothly toward target.
        let mut quiet_stats = None;
        for i in 0..30 {
            let mut quiet = sine_frame(0.02, 440.0, 48_000, 960, i * 960);
            quiet_stats = Some(comp.process_in_place(&mut quiet));
        }
        let quiet_stats = quiet_stats.unwrap();
        assert!(quiet_stats.voice_active);
        assert!(quiet_stats.gain_db > 12.0, "expected strong upward leveling, got {quiet_stats:?}");
        assert!(quiet_stats.output_rms > 0.09 && quiet_stats.output_rms < 0.22, "{quiet_stats:?}");

        // 3. Sudden loud shout (0.95 peak / 0.67 RMS) compresses cleanly and never clips ceiling.
        let mut max_peak = 0.0_f32;
        let mut loud_stats = None;
        for i in 0..15 {
            let mut shout = sine_frame(0.95, 440.0, 48_000, 960, i * 960);
            loud_stats = Some(comp.process_in_place(&mut shout));
            for s in shout {
                max_peak = max_peak.max(s.abs());
            }
        }
        let loud_stats = loud_stats.unwrap();
        assert!(loud_stats.voice_active);
        assert!(loud_stats.gain_db < -3.0, "expected downward compression on shout, got {loud_stats:?}");
        assert!(max_peak <= 0.901, "soft limiter must hold peaks <= ceiling, got {max_peak}");
    }

    #[test]
    fn bypass_mode_preserves_samples_bit_exactly_while_running_vad() {
        let mut comp = VoiceCompressor::new(VoiceCompressorConfig {
            enabled: false,
            ..Default::default()
        });
        let original = sine_frame(0.02, 440.0, 48_000, 960, 0);
        let mut buf = original.clone();
        let stats = comp.process_in_place(&mut buf);
        assert_eq!(buf, original, "bypass must leave PCM bit-identical");
        assert_eq!(stats.gain_db, 0.0);
        assert!(stats.voice_active);
    }
}
