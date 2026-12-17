/**
 * Pure, zero-allocation voice dynamics processor (high-pass + adaptive noise-floor VAD
 * + upward/downward voice compressor + soft-knee peak limiter), bit-aligned with
 * Rust `iris_calls::audio::VoiceCompressor`.
 */

export interface VoiceCompressorConfig {
  /** Sample rate in Hz (default 48000, clamped to 8000..192000). */
  sampleRate: number
  /** When false, PCM samples pass through untouched while RMS and adaptive VAD still run. */
  enabled: boolean
  /** First-order high-pass filter cutoff in Hz to remove DC offset and low rumble (default 80). */
  highPassHz: number
  /** Target speech RMS linear amplitude (default 0.16 ≈ -16 dBFS). */
  targetRms: number
  /** Downward compression ratio above targetRms (default 4.0 = 4:1). */
  ratio: number
  /** Maximum upward gain in dB for quiet voices (default 18.0 dB ≈ 7.94x). */
  maxBoostDb: number
  /** Minimum gain in dB for loud peaks/shouts (default -12.0 dB ≈ 0.25x). */
  minGainDb: number
  /** Gain-reduction attack time constant in ms (default 12.0). */
  attackMs: number
  /** Gain-increase release time constant in ms (default 220.0). */
  releaseMs: number
  /** Slow idle return time constant toward unity gain during silence in ms (default 900.0). */
  idleReleaseMs: number
  /** Absolute minimum RMS speech gate floor (default 0.0025 ≈ -52 dBFS). */
  speechGateRms: number
  /** Adaptive noise floor multiplier for speech gating and VAD (default 2.2). */
  noiseGateMultiplier: number
  /** Voice-activity hangover window in ms across inter-word gaps (default 340.0). */
  vadHangoverMs: number
  /** Soft-knee peak limiter ceiling in linear amplitude (default 0.90 ≈ -0.9 dBFS). */
  ceiling: number
}

export interface VoiceFrameStats {
  /** RMS of the high-passed input frame before dynamics gain. */
  inputRms: number
  /** RMS of the output frame after dynamics/limiting (equals raw input RMS when bypassed). */
  outputRms: number
  /** Applied gain at the end of the frame in dB (0 when bypassed). */
  gainDb: number
  /** True when the adaptive noise-floor gate + hangover considers speech active. */
  voiceActive: boolean
  /** Current adaptive background noise floor estimate (linear RMS). */
  noiseFloor: number
}

export const DEFAULT_VOICE_COMPRESSOR_CONFIG: Readonly<VoiceCompressorConfig> = Object.freeze({
  sampleRate: 48_000,
  enabled: true,
  highPassHz: 80.0,
  targetRms: 0.16,
  ratio: 4.0,
  maxBoostDb: 18.0,
  minGainDb: -12.0,
  attackMs: 12.0,
  releaseMs: 220.0,
  idleReleaseMs: 900.0,
  speechGateRms: 0.0025,
  noiseGateMultiplier: 2.2,
  vadHangoverMs: 340.0,
  ceiling: 0.9,
})

function clamp(v: number, lo: number, hi: number): number {
  return v < lo ? lo : v > hi ? hi : v
}

function dbToLinear(db: number): number {
  return Math.pow(10, db / 20)
}

function linearToDb(lin: number): number {
  return 20 * Math.log10(Math.max(lin, 1e-6))
}

function coeffForMs(ms: number, sampleRate: number): number {
  const sec = Math.max(ms, 0.5) * 0.001
  return Math.exp(-1 / (sec * sampleRate))
}

function softLimit(sample: number, ceiling: number): number {
  const ceil = clamp(ceiling, 0.1, 0.999)
  const knee = ceil * 0.8
  const abs = Math.abs(sample)
  if (abs <= knee) return sample
  const headroom = Math.max(ceil - knee, 1e-4)
  const limited = knee + headroom * Math.tanh((abs - knee) / headroom)
  return sample < 0 ? -limited : limited
}

export class VoiceCompressor {
  private readonly cfg: VoiceCompressorConfig
  private readonly sampleRate: number
  private readonly hpAlpha: number
  private hpPrevIn = 0
  private hpPrevOut = 0
  private readonly attackCoeff: number
  private readonly peakAttackCoeff: number
  private readonly releaseCoeff: number
  private readonly idleCoeff: number
  private readonly maxBoostLin: number
  private readonly minGainLin: number
  private gain = 1
  private noiseFloor = 0.001
  private readonly hangoverSamples: number
  private vadHoldSamples = 0

  constructor(partial: Partial<VoiceCompressorConfig> = {}) {
    const merged: VoiceCompressorConfig = {
      ...DEFAULT_VOICE_COMPRESSOR_CONFIG,
      ...partial,
    }
    merged.sampleRate = Math.round(clamp(merged.sampleRate, 8_000, 192_000))
    merged.highPassHz = clamp(merged.highPassHz, 0, 400)
    merged.targetRms = clamp(merged.targetRms, 0.02, 0.5)
    merged.ratio = clamp(merged.ratio, 1, 20)
    merged.maxBoostDb = clamp(merged.maxBoostDb, 0, 30)
    merged.minGainDb = clamp(merged.minGainDb, -30, 0)
    merged.speechGateRms = clamp(merged.speechGateRms, 0.0005, 0.1)
    merged.noiseGateMultiplier = clamp(merged.noiseGateMultiplier, 1.1, 8)
    merged.vadHangoverMs = clamp(merged.vadHangoverMs, 0, 2_000)
    merged.ceiling = clamp(merged.ceiling, 0.2, 0.99)
    this.cfg = merged

    this.sampleRate = merged.sampleRate
    this.hpAlpha =
      merged.highPassHz > 0
        ? 1 / (1 + (2 * Math.PI * merged.highPassHz) / this.sampleRate)
        : 1
    this.attackCoeff = coeffForMs(merged.attackMs, this.sampleRate)
    this.peakAttackCoeff = coeffForMs(2.0, this.sampleRate)
    this.releaseCoeff = coeffForMs(merged.releaseMs, this.sampleRate)
    this.idleCoeff = coeffForMs(merged.idleReleaseMs, this.sampleRate)
    this.maxBoostLin = dbToLinear(merged.maxBoostDb)
    this.minGainLin = dbToLinear(merged.minGainDb)
    this.hangoverSamples = merged.vadHangoverMs * 0.001 * this.sampleRate
  }

  get config(): Readonly<VoiceCompressorConfig> {
    return this.cfg
  }

  get enabled(): boolean {
    return this.cfg.enabled
  }

  setEnabled(enabled: boolean): void {
    if (this.cfg.enabled !== enabled) {
      this.cfg.enabled = enabled
      if (!enabled) this.gain = 1
    }
  }

  reset(): void {
    this.hpPrevIn = 0
    this.hpPrevOut = 0
    this.gain = 1
    this.noiseFloor = 0.001
    this.vadHoldSamples = 0
  }

  /**
   * Process a mono Float32Array PCM frame in place without allocating.
   * When `enabled === false`, `samples` are never modified while RMS & adaptive VAD still run.
   */
  processInPlace(samples: Float32Array): VoiceFrameStats {
    const len = samples.length
    if (len === 0) {
      return {
        inputRms: 0,
        outputRms: 0,
        gainDb: this.cfg.enabled ? linearToDb(this.gain) : 0,
        voiceActive: this.vadHoldSamples > 0,
        noiseFloor: this.noiseFloor,
      }
    }

    const useHpf = this.cfg.highPassHz > 0
    const enabled = this.cfg.enabled
    let hpSumSq = 0
    let rawSumSq = 0
    for (let i = 0; i < len; i++) {
      const s = samples[i]
      const raw = Number.isFinite(s) ? s : 0
      let filtered = raw
      if (useHpf) {
        filtered = this.hpAlpha * (this.hpPrevOut + raw - this.hpPrevIn)
        this.hpPrevIn = raw
        this.hpPrevOut = filtered
      }
      hpSumSq += filtered * filtered
      if (enabled) {
        samples[i] = filtered
      } else {
        rawSumSq += raw * raw
      }
    }
    const inputRms = Math.sqrt(hpSumSq / len)

    const frameSec = Math.max(len / this.sampleRate, 0.001)
    const framesEquiv = clamp(frameSec / 0.02, 0.1, 4.0)
    if (inputRms < this.noiseFloor) {
      const decay = Math.pow(0.82, framesEquiv)
      this.noiseFloor = this.noiseFloor * decay + inputRms * (1 - decay)
    } else if (inputRms <= this.noiseFloor * this.cfg.noiseGateMultiplier) {
      const rise = Math.pow(0.985, framesEquiv)
      this.noiseFloor = Math.min(0.015, this.noiseFloor * rise + inputRms * (1 - rise))
    } else if (inputRms < 0.025) {
      const slow = Math.pow(0.9985, framesEquiv)
      this.noiseFloor = Math.min(0.012, this.noiseFloor * slow + inputRms * (1 - slow))
    }
    this.noiseFloor = clamp(this.noiseFloor, 0.0001, 0.015)

    const gateThreshold = Math.max(
      this.cfg.speechGateRms,
      this.noiseFloor * this.cfg.noiseGateMultiplier,
    )
    const speechDetected = inputRms >= gateThreshold
    if (speechDetected) {
      this.vadHoldSamples = this.hangoverSamples
    } else {
      this.vadHoldSamples = Math.max(0, this.vadHoldSamples - len)
    }
    const voiceActive = speechDetected || this.vadHoldSamples > 0

    if (!enabled) {
      return {
        inputRms,
        outputRms: Math.sqrt(rawSumSq / len),
        gainDb: 0,
        voiceActive,
        noiseFloor: this.noiseFloor,
      }
    }

    let targetGain = 1
    let useIdleCoeff = false
    if (speechDetected) {
      let desired: number
      if (inputRms <= this.cfg.targetRms) {
        desired = Math.min(this.maxBoostLin, this.cfg.targetRms / Math.max(inputRms, 1e-5))
      } else {
        const exponent = 1 - 1 / this.cfg.ratio
        desired = Math.max(this.minGainLin, Math.pow(this.cfg.targetRms / inputRms, exponent))
      }
      targetGain = clamp(desired, this.minGainLin, this.maxBoostLin)
    } else if (voiceActive) {
      targetGain = this.gain
    } else {
      targetGain = 1
      useIdleCoeff = true
    }

    const ceiling = this.cfg.ceiling
    let gain = this.gain
    let outSumSq = 0
    for (let i = 0; i < len; i++) {
      const x = samples[i]
      const absX = Math.abs(x)
      let stepTarget = targetGain
      let coeff =
        stepTarget < gain
          ? this.attackCoeff
          : useIdleCoeff
            ? this.idleCoeff
            : this.releaseCoeff
      if (absX * gain > ceiling) {
        const peakTarget = Math.max(this.minGainLin, ceiling / Math.max(absX, 1e-5))
        if (peakTarget < stepTarget) {
          stepTarget = peakTarget
          coeff = this.peakAttackCoeff
        }
      }
      gain = coeff * gain + (1 - coeff) * stepTarget
      const y = softLimit(x * gain, ceiling)
      samples[i] = y
      outSumSq += y * y
    }
    this.gain = gain

    return {
      inputRms,
      outputRms: Math.sqrt(outSumSq / len),
      gainDb: linearToDb(gain),
      voiceActive,
      noiseFloor: this.noiseFloor,
    }
  }
}
