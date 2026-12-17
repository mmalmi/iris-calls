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
 * Target max viewers per helper for high-bitrate video (`TRACK_VIDEO_HIGH`) and screen share (`TRACK_SCREEN`).
 * Shards HD/screen across 2..4 helpers in 6..20-person rooms so a single desktop helper never absorbs 20+ Mbps alone.
 */
export const HIGH_BITRATE_TARGET_FANOUT = 5

/**
 * Returns track-aware routing options: tightens `targetFanout` to `HIGH_BITRATE_TARGET_FANOUT` (5)
 * for high-bitrate tracks (`TRACK_VIDEO_HIGH = 3`, `TRACK_SCREEN = 4`) while preserving `base`
 * for audio and low-bitrate thumbnails so audio retains maximal `IC4B` bundling.
 */
export function routeOptionsForTrack(trackId: number, base: ListenerRouteOptions = {}): ListenerRouteOptions {
  if (trackId === 3 || trackId === 4) {
    return {
      ...base,
      targetFanout: Math.max(2, Math.min(base.targetFanout ?? 16, HIGH_BITRATE_TARGET_FANOUT)),
    }
  }
  return base
}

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

function fnv1aUpdateStr(h: number, value: string): number {
  for (let i = 0; i < value.length; i++) {
    h ^= value.charCodeAt(i)
    h = Math.imul(h, 16777619)
  }
  return h
}

function fnv1aUpdateU32Decimal(h: number, value: number): number {
  let v = value >>> 0
  if (v === 0) {
    h ^= 48
    return Math.imul(h, 16777619)
  }
  // Extract decimal digits into fixed stack-like locals without string allocation.
  let d0 = 0, d1 = 0, d2 = 0, d3 = 0, d4 = 0, d5 = 0, d6 = 0, d7 = 0, d8 = 0, d9 = 0
  let n = 0
  while (v > 0) {
    const q = Math.floor(v / 10)
    const digit = 48 + (v - q * 10)
    switch (n) {
      case 0: d0 = digit; break
      case 1: d1 = digit; break
      case 2: d2 = digit; break
      case 3: d3 = digit; break
      case 4: d4 = digit; break
      case 5: d5 = digit; break
      case 6: d6 = digit; break
      case 7: d7 = digit; break
      case 8: d8 = digit; break
      default: d9 = digit; break
    }
    n++
    v = q
  }
  for (let i = n - 1; i >= 0; i--) {
    let ch = 0
    switch (i) {
      case 0: ch = d0; break
      case 1: ch = d1; break
      case 2: ch = d2; break
      case 3: ch = d3; break
      case 4: ch = d4; break
      case 5: ch = d5; break
      case 6: ch = d6; break
      case 7: ch = d7; break
      case 8: ch = d8; break
      default: ch = d9; break
    }
    h ^= ch
    h = Math.imul(h, 16777619)
  }
  return h
}

function fmix32(h: number): number {
  // Murmur3 fmix32 finalizer for full avalanche on short peer IDs.
  h ^= h >>> 16
  h = Math.imul(h, 0x85ebca6b)
  h ^= h >>> 13
  h = Math.imul(h, 0xc2b2ae35)
  h ^= h >>> 16
  return h >>> 0
}

function stableHashTagPeer(tag: number, peer: string): number {
  let h = fnv1aUpdateU32Decimal(2166136261, tag)
  h ^= 58 // ':'
  h = Math.imul(h, 16777619)
  return fmix32(fnv1aUpdateStr(h, peer))
}

function stableHashPair(a: string, b: string): number {
  let h = fnv1aUpdateStr(2166136261, a)
  h ^= 58 // ':'
  h = Math.imul(h, 16777619)
  return fmix32(fnv1aUpdateStr(h, b))
}

function rankBySenderTag(
  eligible: readonly string[],
  senderPeer: string,
  senderTag: number,
  poolSize: number,
): string[] {
  const peers: string[] = []
  const hashes: number[] = []
  for (let i = 0; i < eligible.length && peers.length < poolSize; i++) {
    const peer = eligible[i]
    if (peer === senderPeer) continue
    const hash = stableHashTagPeer(senderTag, peer)
    // Insertion sort directly into parallel arrays (poolSize <= 8 -> ~12 comparisons, 0 wrapper objects).
    let pos = peers.length
    while (pos > 0) {
      const prevHash = hashes[pos - 1]
      if (hash < prevHash || (hash === prevHash && peer >= peers[pos - 1])) break
      peers[pos] = peers[pos - 1]
      hashes[pos] = prevHash
      pos--
    }
    peers[pos] = peer
    hashes[pos] = hash
  }
  return peers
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
  private sortedEligibleCache: string[] | null = null
  private unhealthyUntil = new Map<string, number>()
  private lastHeard = new Map<string, number>()

  constructor(private readonly localPeer: string) {}

  updateCapability(cap: PeerCapability) {
    this.capabilities.set(cap.peer, { ...cap })
    this.sortedEligibleCache = null
  }

  removePeer(peer: string) {
    this.capabilities.delete(peer)
    this.unhealthyUntil.delete(peer)
    this.lastHeard.delete(peer)
    this.sortedEligibleCache = null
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
    this.sortedEligibleCache = null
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

  private getSortedEligible(): readonly string[] {
    if (this.sortedEligibleCache !== null) return this.sortedEligibleCache
    const candidates: PeerCapability[] = []
    for (const cap of this.capabilities.values()) {
      if (!cap.direct || cap.mobile || cap.background || cap.maxFanout < 2) continue
      candidates.push(cap)
    }
    candidates.sort((a, b) => {
      const diff = scoreCapability(b) - scoreCapability(a)
      if (diff !== 0) return diff
      return a.peer < b.peer ? -1 : a.peer > b.peer ? 1 : 0
    })
    this.sortedEligibleCache = candidates.map(c => c.peer)
    return this.sortedEligibleCache
  }

  private getEligibleInternal(now: number): readonly string[] {
    const base = this.getSortedEligible()
    if (this.unhealthyUntil.size === 0) return base
    const out: string[] = []
    for (let i = 0; i < base.length; i++) {
      const peer = base[i]
      const blockedUntil = this.unhealthyUntil.get(peer)
      if (blockedUntil !== undefined && now < blockedUntil) continue
      out.push(peer)
    }
    return out
  }

  eligibleHelpers(now = performance.now()): string[] {
    return [...this.getEligibleInternal(now)]
  }

  mode(now = performance.now()): CallTopologyMode {
    if (this.capabilities.size <= MESH_MAX_PEERS) return 'mesh'
    return this.getEligibleInternal(now).length > 0 ? 'assisted' : 'mesh'
  }

  /**
   * Reports health including `degraded` when a large room (> maxSafeMeshPeers) loses all helpers,
   * so transports cap audio fanout rather than exploding into an N-1 full mesh.
   */
  topologyHealth(now = performance.now(), maxSafeMeshPeers = 12): TopologyHealth {
    const totalPeers = this.capabilities.size
    const eligible = this.getEligibleInternal(now)
    let overloadedHelpers = 0
    for (let i = 0; i < eligible.length; i++) {
      if (this.capabilities.get(eligible[i])?.overloaded) overloadedHelpers++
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
    if (this.capabilities.size <= MESH_MAX_PEERS) return { mode: 'mesh' }
    const eligible = this.getEligibleInternal(now)
    if (!eligible.length) return { mode: 'mesh' }

    let bestPeer: string | undefined
    let bestHash = -1
    let secondPeer: string | undefined
    let secondHash = -1
    let taken = 0
    for (let i = 0; i < eligible.length && taken < 4; i++) {
      const peer = eligible[i]
      if (peer === senderPeer) continue
      const h = stableHashTagPeer(senderTag, peer)
      if (bestPeer === undefined || h > bestHash || (h === bestHash && peer < bestPeer)) {
        secondPeer = bestPeer
        secondHash = bestHash
        bestPeer = peer
        bestHash = h
      } else if (secondPeer === undefined || h > secondHash || (h === secondHash && peer < secondPeer)) {
        secondPeer = peer
        secondHash = h
      }
      taken++
    }
    if (!bestPeer) return { mode: 'mesh' }
    return secondPeer ? { mode: 'assisted', primary: bestPeer, standby: secondPeer } : { mode: 'assisted', primary: bestPeer }
  }

  /** Hot-path helper selection reusing a precomputed eligible list. */
  senderUploadHelpersWithEligible(
    eligible: readonly string[],
    senderPeer: string,
    senderTag: number,
    options: ListenerRouteOptions = {},
  ): string[] {
    if (this.capabilities.size <= MESH_MAX_PEERS || !eligible.length) return []
    const targetFanout = Math.max(2, options.targetFanout ?? 16)
    const maxHelpersPerSender = Math.max(1, options.maxHelpersPerSender ?? 4)
    const maxPool = Math.max(4, options.maxPool ?? 8)
    const poolSize = this.recommendedHelperPoolSize(this.capabilities.size, targetFanout, maxPool)
    const ranked = rankBySenderTag(eligible, senderPeer, senderTag, poolSize)
    if (!ranked.length) return []
    const listeners = Math.max(0, this.capabilities.size - 1)
    const needed = listeners <= targetFanout
      ? 1
      : Math.min(maxHelpersPerSender, Math.ceil(listeners / targetFanout))
    return ranked.slice(0, Math.min(ranked.length, needed))
  }

  /**
   * Returns the deterministic helper set a sender uploads to in large listener-sharded rooms.
   * For rooms <= targetFanout (default 16), uses 1 helper (matching routeForSender);
   * for larger rooms (e.g. 64 players), shards listeners across up to maxHelpersPerSender helpers
   * drawn from a larger pool so concurrent speakers spread evenly without hotspots.
   */
  senderUploadHelpers(
    senderPeer: string,
    senderTag: number,
    now = performance.now(),
    options: ListenerRouteOptions = {},
  ): string[] {
    if (this.capabilities.size <= MESH_MAX_PEERS) return []
    return this.senderUploadHelpersWithEligible(this.getEligibleInternal(now), senderPeer, senderTag, options)
  }

  /**
   * Hot-path listener-sharded route reusing a precomputed eligible helper slice.
   * Uses listener-affine helper preference (`stableHash(listener:helper)`) over the sender's
   * upload helper set so multiple speakers co-locate onto the same helpers per listener,
   * maximizing IC4B bundle consolidation and cutting per-leaf helper links without load skew.
   */
  listenerHelperForSenderWithEligible(
    eligible: readonly string[],
    senderPeer: string,
    senderTag: number,
    listenerPeer: string,
    options: ListenerRouteOptions = {},
  ): SenderHelperRoute {
    if (this.capabilities.size <= MESH_MAX_PEERS || !eligible.length) return { mode: 'mesh' }
    const targetFanout = Math.max(2, options.targetFanout ?? 16)
    const maxHelpersPerSender = Math.max(1, options.maxHelpersPerSender ?? 4)
    const maxPool = Math.max(4, options.maxPool ?? 8)
    const poolSize = this.recommendedHelperPoolSize(this.capabilities.size, targetFanout, maxPool)
    const ranked = rankBySenderTag(eligible, senderPeer, senderTag, poolSize)
    if (!ranked.length) return { mode: 'mesh' }
    const listeners = Math.max(0, this.capabilities.size - 1)
    if (listeners <= targetFanout) {
      if (ranked[0] === listenerPeer) return { mode: 'mesh' }
      const standby = ranked[1] !== listenerPeer ? ranked[1] : ranked[2]
      return standby ? { mode: 'assisted', primary: ranked[0], standby } : { mode: 'assisted', primary: ranked[0] }
    }
    const needed = Math.min(ranked.length, Math.min(maxHelpersPerSender, Math.ceil(listeners / targetFanout)))
    for (let i = 0; i < needed; i++) {
      if (ranked[i] === listenerPeer) return { mode: 'mesh' }
    }

    // Listener-affine single-pass top-2 over sender's upload helpers (maximizes IC4B bundling!).
    let primary: string | undefined
    let primaryHash = -1
    let standby: string | undefined
    let standbyHash = -1
    for (let i = 0; i < needed; i++) {
      const hPeer = ranked[i]
      const h = stableHashPair(listenerPeer, hPeer)
      if (primary === undefined || h > primaryHash || (h === primaryHash && hPeer < primary)) {
        standby = primary
        standbyHash = primaryHash
        primary = hPeer
        primaryHash = h
      } else if (standby === undefined || h > standbyHash || (h === standbyHash && hPeer < standby)) {
        standby = hPeer
        standbyHash = h
      }
    }
    if (!standby) {
      standby = ranked.find(h => h !== primary && h !== listenerPeer)
    }
    return standby ? { mode: 'assisted', primary, standby } : { mode: 'assisted', primary }
  }

  /**
   * Listener-sharded route for a specific (sender, listener) pair:
   * - Rooms <= targetFanout: single HRW helper + warm standby (matches routeForSender).
   * - Large rooms (> targetFanout): assigns listener deterministically via listener-affine HRW
   *   to 1 of the sender's upload helpers, with another active upload helper as warm standby (0.5-RTT failover!).
   * - If listenerPeer IS one of the sender's upload helpers, returns mode 'mesh' (receives direct from sender).
   */
  listenerHelperForSender(
    senderPeer: string,
    senderTag: number,
    listenerPeer: string,
    now = performance.now(),
    options: ListenerRouteOptions = {},
  ): SenderHelperRoute {
    if (this.capabilities.size <= MESH_MAX_PEERS) return { mode: 'mesh' }
    return this.listenerHelperForSenderWithEligible(
      this.getEligibleInternal(now),
      senderPeer,
      senderTag,
      listenerPeer,
      options,
    )
  }

  /** Track-aware upload helper set (`routeOptionsForTrack` tightens fanout for HD video & screen). */
  senderUploadHelpersForTrack(
    senderPeer: string,
    senderTag: number,
    trackId: number,
    now = performance.now(),
    baseOptions: ListenerRouteOptions = {},
  ): string[] {
    return this.senderUploadHelpers(senderPeer, senderTag, now, routeOptionsForTrack(trackId, baseOptions))
  }

  /** Track-aware listener helper route (`routeOptionsForTrack` tightens fanout for HD video & screen). */
  listenerHelperForTrack(
    senderPeer: string,
    senderTag: number,
    trackId: number,
    listenerPeer: string,
    now = performance.now(),
    baseOptions: ListenerRouteOptions = {},
  ): SenderHelperRoute {
    return this.listenerHelperForSender(
      senderPeer,
      senderTag,
      listenerPeer,
      now,
      routeOptionsForTrack(trackId, baseOptions),
    )
  }

  /** Hot-path track-aware listener helper route reusing a precomputed eligible helper slice. */
  listenerHelperForTrackWithEligible(
    eligible: readonly string[],
    senderPeer: string,
    senderTag: number,
    trackId: number,
    listenerPeer: string,
    baseOptions: ListenerRouteOptions = {},
  ): SenderHelperRoute {
    return this.listenerHelperForSenderWithEligible(
      eligible,
      senderPeer,
      senderTag,
      listenerPeer,
      routeOptionsForTrack(trackId, baseOptions),
    )
  }

  /**
   * Stage mode (1 presenter + many listeners): distributes listeners evenly across top direct helpers
   * while respecting each helper's maxFanout cap so depth stays <= 2 hops and no helper overloads.
   */
  stageHelperForListener(presenterPeer: string, listenerPeer: string, now = performance.now(), maxHelpers = 4): string | undefined {
    const eligible = this.getEligibleInternal(now)
    const pool: string[] = []
    for (let i = 0; i < eligible.length && pool.length < maxHelpers; i++) {
      const peer = eligible[i]
      if (peer !== presenterPeer && peer !== listenerPeer) pool.push(peer)
    }
    if (!pool.length) return undefined
    const poolSet = new Set(pool)
    // Deterministic balanced assignment across known non-helper listeners.
    const listeners = [...this.capabilities.keys()]
      .filter(peer => peer !== presenterPeer && !poolSet.has(peer))
      .sort()
    if (!listeners.includes(listenerPeer)) listeners.push(listenerPeer)
    const load = new Map<string, number>(pool.map(h => [h, 0]))
    const perHelperTarget = Math.max(1, Math.ceil(listeners.length / pool.length))

    for (const listener of listeners) {
      const scored = pool.map(h => ({ peer: h, hash: stableHashPair(listener, h) }))
      scored.sort((a, b) => {
        if (b.hash !== a.hash) return b.hash - a.hash
        return a.peer < b.peer ? -1 : a.peer > b.peer ? 1 : 0
      })
      const chosen = scored.find(s => {
        const count = load.get(s.peer) ?? 0
        const cap = this.capabilities.get(s.peer)?.maxFanout ?? perHelperTarget
        return count < Math.min(perHelperTarget, cap)
      })?.peer ?? scored.find(s => (load.get(s.peer) ?? 0) < (this.capabilities.get(s.peer)?.maxFanout ?? Infinity))?.peer ?? scored[0].peer
      load.set(chosen, (load.get(chosen) ?? 0) + 1)
      if (listener === listenerPeer) return chosen
    }
    return pool[0]
  }

  /** Returns the helper set a stage presenter must upload to (at most maxHelpers). */
  stagePresenterHelpers(presenterPeer: string, now = performance.now(), maxHelpers = 4): string[] {
    const eligible = this.getEligibleInternal(now)
    const out: string[] = []
    for (let i = 0; i < eligible.length && out.length < maxHelpers; i++) {
      if (eligible[i] !== presenterPeer) out.push(eligible[i])
    }
    return out
  }

  get selfPeer(): string {
    return this.localPeer
  }
}
