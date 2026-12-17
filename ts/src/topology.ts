export type CallTopologyMode = 'mesh' | 'assisted'
export type CallHealthMode = CallTopologyMode | 'degraded'

export interface PeerCapability {
  peer: string
  /** True only when a direct WebRTC/UDP FIPS path is established (not a seed detour). */
  direct: boolean
  /** Measured or quantized round-trip latency in ms. */
  rttMs: number
  /** Estimated available upload headroom in kbps. */
  uplinkKbps: number
  /** Phones/tablets are excluded from forwarding duties by default. */
  mobile: boolean
  /** Background/hidden tabs are excluded from forwarding duties by default. */
  background: boolean
  /** Maximum concurrent downstream leaves this peer is willing to serve. */
  maxFanout: number
  /** Optional overload flag set when a helper exceeds its egress budget (deprioritizes new fanout). */
  overloaded?: boolean
}

export interface SenderHelperRoute {
  mode: CallTopologyMode
  primary?: string
  standby?: string
}

export interface ListenerRouteOptions {
  /** Target max listeners per helper per sender before splitting across multiple helpers (default 16). */
  targetFanout?: number
  /** Max helpers one sender uploads to in large rooms (default 4). */
  maxHelpersPerSender?: number
  /** Max top desktop helper candidates in the shared sharding pool (default 8). */
  maxPool?: number
}

export interface TopologyHealth {
  mode: CallHealthMode
  totalPeers: number
  eligibleHelpers: number
  overloadedHelpers: number
  recommendedAudioCap: number
}

const UNHEALTHY_COOLDOWN_MS = 15_000
const MESH_MAX_PEERS = 4
const OVERLOAD_PENALTY = 10_000_000

/**
 * Quantizes RTT into coarse shared tiers so all peers in a large room feed identical
 * capability scores into CallTopology and converge on the exact same helper pool.
 */
export function quantizeRttMs(rttMs: number): number {
  if (!Number.isFinite(rttMs) || rttMs < 0) return 50
  if (rttMs <= 40) return 20
  if (rttMs <= 100) return 70
  if (rttMs <= 220) return 150
  return 300
}

function scoreCapability(cap: PeerCapability): number {
  const uplinkScore = Math.min(cap.uplinkKbps, 1_000_000) * 10
  const fanoutScore = Math.min(cap.maxFanout, 200) * 500
  const latencyPenalty = Math.min(cap.rttMs, 1000) * 20
  const overloadPenalty = cap.overloaded ? OVERLOAD_PENALTY : 0
  return uplinkScore + fanoutScore - latencyPenalty - overloadPenalty
}

function stableHash(value: string): number {
  let h = 2166136261
  for (let i = 0; i < value.length; i++) {
    h ^= value.charCodeAt(i)
    h = Math.imul(h, 16777619)
  }
  // Murmur3 fmix32 finalizer for full avalanche on short peer IDs.
  h ^= h >>> 16
  h = Math.imul(h, 0x85ebca6b)
  h ^= h >>> 13
  h = Math.imul(h, 0xc2b2ae35)
  h ^= h >>> 16
  return h >>> 0
}

/**
 * Route-aware pure-P2P topology controller.
 * - Keeps direct 1-hop mesh for small rooms (<=4 total).
 * - Elects only direct-connected, foreground desktop participants as helpers.
 * - Shards senders and (in large rooms) listeners across top helpers with deterministic warm standby failover.
 * - Tracks helper liveness & WebRTC disconnects so 1..n silent helper drops fail over within seconds.
 */
export class CallTopology {
  private capabilities = new Map<string, PeerCapability>()
  private unhealthyUntil = new Map<string, number>()
  private lastHeard = new Map<string, number>()

  constructor(private readonly localPeer: string) {}

  updateCapability(cap: PeerCapability) {
    this.capabilities.set(cap.peer, { ...cap })
  }

  removePeer(peer: string) {
    this.capabilities.delete(peer)
    this.unhealthyUntil.delete(peer)
    this.lastHeard.delete(peer)
  }

  markHelperUnhealthy(peer: string, now = performance.now(), cooldownMs = UNHEALTHY_COOLDOWN_MS) {
    this.unhealthyUntil.set(peer, now + Math.max(1000, cooldownMs))
  }

  clearUnhealthy(peer: string) {
    this.unhealthyUntil.delete(peer)
  }

  isHelperUnhealthy(peer: string, now = performance.now()): boolean {
    const until = this.unhealthyUntil.get(peer)
    return until !== undefined && now < until
  }

  /** Record any verified inbound traffic (media, pong, cap, commit) from a peer for fast failover. */
  recordPeerActivity(peer: string, now = performance.now()) {
    this.lastHeard.set(peer, now)
  }

  /**
   * Immediately handles a confirmed local direct-link drop to a peer:
   * clears stale `direct: true` and marks previously eligible helpers unhealthy so traffic fails over at once.
   */
  markDirectDisconnected(peer: string, now = performance.now()): boolean {
    const cap = this.capabilities.get(peer)
    if (!cap) return false
    const wasEligible = cap.direct && !cap.mobile && !cap.background && cap.maxFanout >= 2 && !this.isHelperUnhealthy(peer, now)
    cap.direct = false
    if (wasEligible) {
      this.markHelperUnhealthy(peer, now)
    }
    return wasEligible
  }

  /**
   * Marks any actively used helper silent for > staleMs unhealthy (default 4.5s).
   * Newly tracked helpers receive one full staleMs grace window before expiring.
   */
  expireStaleHelpers(activeHelpers: Iterable<string>, staleMs = 4500, now = performance.now()): string[] {
    const expired: string[] = []
    const checked = new Set<string>()
    for (const peer of activeHelpers) {
      if (!peer || peer === this.localPeer || checked.has(peer)) continue
      checked.add(peer)
      if (!this.capabilities.has(peer) || this.isHelperUnhealthy(peer, now)) continue
      const heard = this.lastHeard.get(peer)
      if (heard === undefined) {
        this.lastHeard.set(peer, now)
        continue
      }
      if (now - heard > staleMs) {
        this.markHelperUnhealthy(peer, now)
        expired.push(peer)
      }
    }
    return expired
  }

  peerCount(): number {
    return this.capabilities.size
  }

  eligibleHelpers(now = performance.now()): string[] {
    const candidates: PeerCapability[] = []
    for (const cap of this.capabilities.values()) {
      const blockedUntil = this.unhealthyUntil.get(cap.peer)
      if (blockedUntil !== undefined && now < blockedUntil) continue
      if (!cap.direct || cap.mobile || cap.background || cap.maxFanout < 2) continue
      candidates.push(cap)
    }
    candidates.sort((a, b) => {
      const diff = scoreCapability(b) - scoreCapability(a)
      if (diff !== 0) return diff
      return a.peer < b.peer ? -1 : a.peer > b.peer ? 1 : 0
    })
    return candidates.map(c => c.peer)
  }

  mode(now = performance.now()): CallTopologyMode {
    if (this.capabilities.size <= MESH_MAX_PEERS) return 'mesh'
    return this.eligibleHelpers(now).length > 0 ? 'assisted' : 'mesh'
  }

  /**
   * Reports health including `degraded` when a large room (> maxSafeMeshPeers) loses all helpers,
   * so transports cap audio fanout rather than exploding into an N-1 full mesh.
   */
  topologyHealth(now = performance.now(), maxSafeMeshPeers = 12): TopologyHealth {
    const totalPeers = this.capabilities.size
    const eligible = this.eligibleHelpers(now)
    let overloadedHelpers = 0
    for (const peer of eligible) {
      if (this.capabilities.get(peer)?.overloaded) overloadedHelpers++
    }
    if (totalPeers <= MESH_MAX_PEERS) {
      return { mode: 'mesh', totalPeers, eligibleHelpers: eligible.length, overloadedHelpers, recommendedAudioCap: 8 }
    }
    if (eligible.length > 0) {
      const healthyCount = eligible.length - overloadedHelpers
      const recommendedAudioCap = healthyCount === 0 ? 2 : totalPeers > 16 ? 4 : 8
      return { mode: 'assisted', totalPeers, eligibleHelpers: eligible.length, overloadedHelpers, recommendedAudioCap }
    }
    if (totalPeers <= maxSafeMeshPeers) {
      return { mode: 'mesh', totalPeers, eligibleHelpers: 0, overloadedHelpers: 0, recommendedAudioCap: 4 }
    }
    return { mode: 'degraded', totalPeers, eligibleHelpers: 0, overloadedHelpers: 0, recommendedAudioCap: 2 }
  }

  /** Recommended active helper pool size scaling cleanly from 4 (<=24 peers) up to maxPool (default 8 at 48..64 peers). */
  recommendedHelperPoolSize(totalPeers = this.capabilities.size, _targetFanout = 16, maxPool = 8): number {
    if (totalPeers <= 24) return 4
    return Math.min(Math.max(4, maxPool), Math.max(4, Math.ceil(totalPeers / 6)))
  }

  /**
   * Selects a deterministic primary + warm standby helper for a given sender using
   * Rendezvous (HRW) hashing over the top helper tier. When the primary fails,
   * the exact warm standby is promoted without reshuffling unrelated senders.
   */
  routeForSender(senderPeer: string, senderTag: number, now = performance.now()): SenderHelperRoute {
    const currentMode = this.mode(now)
    if (currentMode === 'mesh') return { mode: 'mesh' }

    const helpers = this.eligibleHelpers(now).filter(peer => peer !== senderPeer)
    if (!helpers.length) return { mode: 'mesh' }

    const pool = helpers.slice(0, Math.min(helpers.length, 4))
    const ranked = [...pool].sort((a, b) => {
      const ha = stableHash(`${senderTag >>> 0}:${a}`)
      const hb = stableHash(`${senderTag >>> 0}:${b}`)
      if (hb !== ha) return hb - ha
      return a < b ? -1 : a > b ? 1 : 0
    })
    return { mode: 'assisted', primary: ranked[0], standby: ranked[1] }
  }

  /**
   * Returns the deterministic helper set a sender uploads to in large listener-sharded rooms.
   * For rooms <= targetFanout (default 16), uses 1 helper (matching routeForSender);
   * for larger rooms (e.g. 64 players), shards listeners across up to maxHelpersPerSender helpers
   * drawn from a larger pool (up to maxPool=12) so concurrent speakers spread evenly without hotspots.
   */
  senderUploadHelpers(
    senderPeer: string,
    senderTag: number,
    now = performance.now(),
    options: ListenerRouteOptions = {},
  ): string[] {
    if (this.mode(now) === 'mesh') return []
    const helpers = this.eligibleHelpers(now).filter(peer => peer !== senderPeer)
    if (!helpers.length) return []
    const targetFanout = Math.max(2, options.targetFanout ?? 16)
    const maxHelpersPerSender = Math.max(1, options.maxHelpersPerSender ?? 4)
    const maxPool = Math.max(4, options.maxPool ?? 8)
    const poolSize = this.recommendedHelperPoolSize(this.capabilities.size, targetFanout, maxPool)
    const pool = helpers.slice(0, Math.min(helpers.length, poolSize))
    const ranked = [...pool].sort((a, b) => {
      const ha = stableHash(`${senderTag >>> 0}:${a}`)
      const hb = stableHash(`${senderTag >>> 0}:${b}`)
      if (hb !== ha) return hb - ha
      return a < b ? -1 : a > b ? 1 : 0
    })
    const listeners = Math.max(0, this.capabilities.size - 1)
    const needed = listeners <= targetFanout
      ? 1
      : Math.min(maxHelpersPerSender, Math.ceil(listeners / targetFanout))
    return ranked.slice(0, Math.min(ranked.length, needed))
  }

  /**
   * Listener-sharded route for a specific (sender, listener) pair:
   * - Rooms <= targetFanout: single HRW helper + warm standby (matches routeForSender).
   * - Large rooms (> targetFanout): assigns listener deterministically to 1 of the sender's upload helpers,
   *   with another of the sender's active upload helpers as warm standby (0.5-RTT failover on 1-helper drop!).
   * - If listenerPeer IS one of the sender's upload helpers, returns mode 'mesh' (receives direct from sender).
   */
  listenerHelperForSender(
    senderPeer: string,
    senderTag: number,
    listenerPeer: string,
    now = performance.now(),
    options: ListenerRouteOptions = {},
  ): SenderHelperRoute {
    if (this.mode(now) === 'mesh') return { mode: 'mesh' }
    const helpers = this.eligibleHelpers(now).filter(peer => peer !== senderPeer)
    if (!helpers.length) return { mode: 'mesh' }
    const targetFanout = Math.max(2, options.targetFanout ?? 16)
    const maxHelpersPerSender = Math.max(1, options.maxHelpersPerSender ?? 4)
    const maxPool = Math.max(4, options.maxPool ?? 8)
    const poolSize = this.recommendedHelperPoolSize(this.capabilities.size, targetFanout, maxPool)
    const pool = helpers.slice(0, Math.min(helpers.length, poolSize))
    const ranked = [...pool].sort((a, b) => {
      const ha = stableHash(`${senderTag >>> 0}:${a}`)
      const hb = stableHash(`${senderTag >>> 0}:${b}`)
      if (hb !== ha) return hb - ha
      return a < b ? -1 : a > b ? 1 : 0
    })
    const listeners = Math.max(0, this.capabilities.size - 1)
    if (listeners <= targetFanout) {
      if (ranked[0] === listenerPeer) return { mode: 'mesh' }
      return { mode: 'assisted', primary: ranked[0], standby: ranked[1] !== listenerPeer ? ranked[1] : ranked[2] }
    }
    const needed = Math.min(maxHelpersPerSender, Math.ceil(listeners / targetFanout))
    const senderHelpers = ranked.slice(0, Math.min(ranked.length, needed))
    if (senderHelpers.includes(listenerPeer)) {
      return { mode: 'mesh' }
    }
    const listenerRanked = [...senderHelpers].sort((a, b) => {
      const ha = stableHash(`${listenerPeer}:${senderTag >>> 0}:${a}`)
      const hb = stableHash(`${listenerPeer}:${senderTag >>> 0}:${b}`)
      if (hb !== ha) return hb - ha
      return a < b ? -1 : a > b ? 1 : 0
    })
    const primary = listenerRanked[0]
    const standby = listenerRanked[1] ?? ranked.find(h => h !== primary && h !== listenerPeer)
    return { mode: 'assisted', primary, standby }
  }

  /**
   * Stage mode (1 presenter + many listeners): distributes listeners evenly across top direct helpers
   * while respecting each helper's maxFanout cap so depth stays <= 2 hops and no helper overloads.
   */
  stageHelperForListener(presenterPeer: string, listenerPeer: string, now = performance.now(), maxHelpers = 4): string | undefined {
    const helpers = this.eligibleHelpers(now).filter(peer => peer !== presenterPeer && peer !== listenerPeer)
    if (!helpers.length) return undefined
    const pool = helpers.slice(0, Math.min(helpers.length, maxHelpers))
    const poolSet = new Set(pool)
    // Deterministic balanced assignment across known non-helper listeners.
    const listeners = [...this.capabilities.keys()]
      .filter(peer => peer !== presenterPeer && !poolSet.has(peer))
      .sort()
    if (!listeners.includes(listenerPeer)) listeners.push(listenerPeer)
    const load = new Map<string, number>(pool.map(h => [h, 0]))
    const perHelperTarget = Math.max(1, Math.ceil(listeners.length / pool.length))

    for (const listener of listeners) {
      const ranked = [...pool].sort((a, b) => {
        const ha = stableHash(`${listener}:${a}`)
        const hb = stableHash(`${listener}:${b}`)
        if (hb !== ha) return hb - ha
        return a < b ? -1 : a > b ? 1 : 0
      })
      const chosen = ranked.find(h => {
        const count = load.get(h) ?? 0
        const cap = this.capabilities.get(h)?.maxFanout ?? perHelperTarget
        return count < Math.min(perHelperTarget, cap)
      }) ?? ranked.find(h => (load.get(h) ?? 0) < (this.capabilities.get(h)?.maxFanout ?? Infinity)) ?? ranked[0]
      load.set(chosen, (load.get(chosen) ?? 0) + 1)
      if (listener === listenerPeer) return chosen
    }
    return pool[0]
  }

  /** Returns the helper set a stage presenter must upload to (at most maxHelpers). */
  stagePresenterHelpers(presenterPeer: string, now = performance.now(), maxHelpers = 4): string[] {
    const helpers = this.eligibleHelpers(now).filter(peer => peer !== presenterPeer)
    return helpers.slice(0, Math.min(helpers.length, maxHelpers))
  }

  get selfPeer(): string {
    return this.localPeer
  }
}
