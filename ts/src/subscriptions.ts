import {
  TRACK_AUDIO,
  TRACK_SCREEN,
  TRACK_VIDEO_HIGH,
  TRACK_VIDEO_LOW,
  type TrackId,
} from './protocolV4.js'

export type VideoLayer = 'none' | 'low' | 'high'

export interface PeerSubscription {
  audio: boolean
  video: VideoLayer
  screen: boolean
}

export interface ViewportPeer {
  peer: string
  videoEnabled: boolean
  screenSharing: boolean
}

export interface ViewportSubscriptionInput {
  peers: readonly ViewportPeer[]
  focusedPeer: string | null
  maxVideoDecoders?: number
  degradedPeers?: ReadonlySet<string>
  overrides?: ReadonlyMap<string, Partial<PeerSubscription>>
  /** Set false to deafen / unsubscribe from all remote audio tracks (default true). */
  audioEnabled?: boolean
  /** Optional receiver-selected active audio set (e.g. from ActiveAudioSelector top-4). */
  activeAudioPeers?: ReadonlySet<string>
}

export function subscriptionToTracks(sub: PeerSubscription): TrackId[] {
  const tracks: TrackId[] = []
  if (sub.audio) tracks.push(TRACK_AUDIO)
  if (sub.video === 'low') tracks.push(TRACK_VIDEO_LOW)
  else if (sub.video === 'high') tracks.push(TRACK_VIDEO_HIGH)
  if (sub.screen) tracks.push(TRACK_SCREEN)
  return tracks
}

export function tracksToSubscription(tracks: readonly TrackId[]): PeerSubscription {
  const hasHigh = tracks.includes(TRACK_VIDEO_HIGH)
  const hasLow = tracks.includes(TRACK_VIDEO_LOW)
  return {
    audio: tracks.includes(TRACK_AUDIO),
    video: hasHigh ? 'high' : hasLow ? 'low' : 'none',
    screen: tracks.includes(TRACK_SCREEN),
  }
}

export function subscriptionsEqual(a: PeerSubscription | undefined, b: PeerSubscription | undefined): boolean {
  if (!a || !b) return a === b
  return a.audio === b.audio && a.video === b.video && a.screen === b.screen
}

/** Compute RMS amplitude [0..1] of a mono PCM frame (used locally or for E2EE energy beacons, never cleartext headers). */
export function computeAudioRms(pcm: Float32Array): number {
  if (!pcm.length) return 0
  let sum = 0
  for (let i = 0; i < pcm.length; i++) {
    const s = pcm[i]
    sum += s * s
  }
  return Math.min(1, Math.sqrt(sum / pcm.length))
}

/** Compact logarithmic 1-byte energy quantization [0..255] for E2EE activity beacons. */
export function quantizeEnergyByte(rms: number): number {
  if (!Number.isFinite(rms) || rms <= 0.0005) return 0
  const clamped = Math.min(1, rms)
  // Map [-66 dBFS .. 0 dBFS] linearly into [1..255].
  const db = 20 * Math.log10(clamped)
  return Math.max(1, Math.min(255, Math.round(((db + 66) / 66) * 255)))
}

export function dequantizeEnergyByte(level: number): number {
  if (!Number.isFinite(level) || level <= 0) return 0
  const clamped = Math.min(255, level)
  const db = (clamped / 255) * 66 - 66
  return Math.pow(10, db / 20)
}

export interface ActiveAudioSelectorOptions {
  /** Maximum simultaneous remote speakers to subscribe to (default 4). */
  maxSpeakers?: number
  /** Sticky hold window in ms before an active speaker yields to a quieter peer (default 1500). */
  holdMs?: number
  /** Minimum RMS energy considered active speech (default 0.004). */
  energyFloor?: number
  /** Loudness margin required to preempt a held active speaker (default 1.25 = +25%). */
  switchMargin?: number
}

interface SpeakerEntry {
  energy: number
  priority: number
  lastActiveAt: number
  selectedAt: number
}

/**
 * Receiver-side top-K active audio selector (zero cleartext VAD exposed to forwarders).
 * Fed by locally decrypted audio RMS or E2EE energy/priority beacons (team, proximity, focus).
 * Uses sticky hold + hysteresis switchMargin so listener subscriptions never thrash during overlaps.
 */
export class ActiveAudioSelector {
  private maxSpeakers: number
  private readonly holdMs: number
  private readonly energyFloor: number
  private readonly switchMargin: number
  private speakers = new Map<string, SpeakerEntry>()
  private selected = new Set<string>()

  constructor(options: ActiveAudioSelectorOptions = {}) {
    this.maxSpeakers = Math.max(1, options.maxSpeakers ?? 4)
    this.holdMs = Math.max(100, options.holdMs ?? 1500)
    this.energyFloor = Math.max(0, options.energyFloor ?? 0.004)
    this.switchMargin = Math.max(1, options.switchMargin ?? 1.25)
  }

  setMaxSpeakers(maxSpeakers: number) {
    this.maxSpeakers = Math.max(1, Math.floor(maxSpeakers))
  }

  reportActivity(peer: string, energy: number, priority = 0, now = performance.now()) {
    if (!Number.isFinite(energy) || energy < this.energyFloor) return
    const prev = this.speakers.get(peer)
    // Fast attack, smooth decay so transient syllables stay stable.
    const smoothed = prev ? (energy > prev.energy ? energy : prev.energy * 0.65 + energy * 0.35) : energy
    this.speakers.set(peer, {
      energy: smoothed,
      priority,
      lastActiveAt: now,
      selectedAt: prev?.selectedAt ?? -Infinity,
    })
  }

  removePeer(peer: string) {
    this.speakers.delete(peer)
    this.selected.delete(peer)
  }

  clear() {
    this.speakers.clear()
    this.selected.clear()
  }

  select(now = performance.now()): Set<string> {
    // Expire speakers silent beyond 2 * holdMs.
    const expireMs = this.holdMs * 2
    for (const [peer, state] of this.speakers) {
      if (now - state.lastActiveAt > expireMs) {
        this.speakers.delete(peer)
        this.selected.delete(peer)
      }
    }

    const candidates = [...this.speakers.entries()].map(([peer, state]) => {
      const held = this.selected.has(peer) && now - state.lastActiveAt <= this.holdMs
      const effectiveEnergy = held ? state.energy * this.switchMargin : state.energy
      return { peer, state, held, effectiveEnergy }
    })

    candidates.sort((a, b) => {
      if (b.state.priority !== a.state.priority) return b.state.priority - a.state.priority
      const diff = b.effectiveEnergy - a.effectiveEnergy
      if (Math.abs(diff) > 1e-9) return diff
      return b.state.lastActiveAt - a.state.lastActiveAt || (a.peer < b.peer ? -1 : a.peer > b.peer ? 1 : 0)
    })

    const next = new Set<string>()
    for (const item of candidates.slice(0, this.maxSpeakers)) {
      next.add(item.peer)
      item.state.selectedAt = now
    }
    this.selected = next
    return new Set(next)
  }
}

/**
 * Computes receiver-driven track/layer subscriptions from UI layout and hardware decoder budget.
 * - Preserves overlapping speech (audio=true by default; optional activeAudioPeers caps to top-K).
 * - Small rooms (<=4 total) subscribe HD by default; larger grids subscribe thumbnails (low) unless focused.
 * - Caps concurrent video/screen decoders to avoid mobile hardware decoder exhaustion.
 */
export function computeViewportSubscriptions(input: ViewportSubscriptionInput): Map<string, PeerSubscription> {
  const {
    peers,
    focusedPeer,
    maxVideoDecoders = 9,
    degradedPeers,
    overrides,
    audioEnabled = true,
    activeAudioPeers,
  } = input
  const result = new Map<string, PeerSubscription>()
  const totalParticipants = peers.length + 1
  const smallRoom = totalParticipants <= 4

  // Order peers so focused & screen-sharing peers claim decoder budget first.
  const ordered = [...peers].sort((a, b) => {
    const aFocus = a.peer === focusedPeer ? 0 : 1
    const bFocus = b.peer === focusedPeer ? 0 : 1
    if (aFocus !== bFocus) return aFocus - bFocus
    const aScreen = a.screenSharing ? 0 : 1
    const bScreen = b.screenSharing ? 0 : 1
    if (aScreen !== bScreen) return aScreen - bScreen
    const aVideo = a.videoEnabled ? 0 : 1
    const bVideo = b.videoEnabled ? 0 : 1
    return aVideo - bVideo
  })

  let decodersUsed = 0
  for (const item of ordered) {
    const override = overrides?.get(item.peer)
    const degraded = degradedPeers?.has(item.peer) ?? false
    const isFocused = item.peer === focusedPeer

    let screen = false
    let video: VideoLayer = 'none'

    if (item.screenSharing && decodersUsed < maxVideoDecoders) {
      screen = true
      decodersUsed++
      if (item.videoEnabled && isFocused && decodersUsed < maxVideoDecoders) {
        video = 'low'
        decodersUsed++
      }
    } else if (item.videoEnabled && decodersUsed < maxVideoDecoders) {
      const wantsHigh = isFocused || (!focusedPeer && smallRoom)
      video = wantsHigh && !degraded ? 'high' : 'low'
      decodersUsed++
    }

    const defaultAudio = audioEnabled && (!activeAudioPeers || activeAudioPeers.has(item.peer))
    const sub: PeerSubscription = {
      audio: override?.audio ?? defaultAudio,
      video: override?.video ?? video,
      screen: override?.screen ?? screen,
    }
    result.set(item.peer, sub)
  }

  return result
}

export interface PublisherDemand {
  wantAudio: boolean
  wantLow: boolean
  wantHigh: boolean
  wantScreen: boolean
  audioTargets: string[]
  lowTargets: string[]
  highTargets: string[]
  screenTargets: string[]
  tracksForPeer(peer: string): TrackId[]
}

/** Aggregates all remote subscribers' demand so unused encoders (e.g. HD) can be stopped cleanly. */
export function aggregatePublisherDemand(subs: ReadonlyMap<string, PeerSubscription>): PublisherDemand {
  const audioTargets: string[] = []
  const lowTargets: string[] = []
  const highTargets: string[] = []
  const screenTargets: string[] = []

  for (const [peer, sub] of subs) {
    if (sub.audio) audioTargets.push(peer)
    if (sub.video === 'low') lowTargets.push(peer)
    else if (sub.video === 'high') highTargets.push(peer)
    if (sub.screen) screenTargets.push(peer)
  }

  return {
    wantAudio: audioTargets.length > 0,
    wantLow: lowTargets.length > 0,
    wantHigh: highTargets.length > 0,
    wantScreen: screenTargets.length > 0,
    audioTargets,
    lowTargets,
    highTargets,
    screenTargets,
    tracksForPeer(peer: string): TrackId[] {
      const sub = subs.get(peer)
      return sub ? subscriptionToTracks(sub) : []
    },
  }
}

export interface LayerHealthSample {
  expected: number
  received: number
  intervalMs: number
}

interface GuardState {
  degraded: boolean
  healthyMs: number
  badWindows: number
  lastUpdate: number
}

/**
 * Per-receiver adaptive layer guard.
 * When a single receiver's link degrades on HD, it switches itself to low without affecting healthy receivers.
 */
export class ReceiverLayerGuard {
  private readonly downgradeLossRatio: number
  private readonly recoverHealthyMs: number
  private states = new Map<string, GuardState>()

  constructor(options: { downgradeLossRatio?: number; recoverHealthyMs?: number } = {}) {
    this.downgradeLossRatio = options.downgradeLossRatio ?? 0.12
    this.recoverHealthyMs = options.recoverHealthyMs ?? 6000
  }

  isDegraded(peer: string): boolean {
    return this.states.get(peer)?.degraded ?? false
  }

  degradedSet(): Set<string> {
    const out = new Set<string>()
    for (const [peer, state] of this.states) if (state.degraded) out.add(peer)
    return out
  }

  removePeer(peer: string) {
    this.states.delete(peer)
  }

  clear() {
    this.states.clear()
  }

  report(peer: string, currentLayer: VideoLayer, sample: LayerHealthSample, now = performance.now()): VideoLayer {
    if (currentLayer === 'none') return 'none'
    let state = this.states.get(peer)
    if (!state) {
      state = { degraded: false, healthyMs: 0, badWindows: 0, lastUpdate: now }
      this.states.set(peer, state)
    }
    state.lastUpdate = now
    const expected = Math.max(0, sample.expected)
    const received = Math.max(0, sample.received)
    const loss = expected > 0 ? Math.max(0, expected - received) / expected : (received === 0 ? 1 : 0)

    if (currentLayer === 'high') {
      if (loss > this.downgradeLossRatio || (expected >= 5 && received === 0)) {
        state.degraded = true
        state.healthyMs = 0
        state.badWindows++
        return 'low'
      }
      state.badWindows = 0
      return 'high'
    }

    // Currently on low while viewport may prefer high: track sustained healthy reception to recover.
    if (state.degraded) {
      if (loss <= 0.03 && received > 0) {
        state.healthyMs += Math.max(0, sample.intervalMs)
        if (state.healthyMs >= this.recoverHealthyMs) {
          state.degraded = false
          state.healthyMs = 0
          return 'high'
        }
      } else {
        state.healthyMs = 0
      }
      return 'low'
    }

    return currentLayer
  }
}
