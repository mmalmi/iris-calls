import {
  FLAG_DISCARDABLE,
  FLAG_ENCRYPTED,
  FLAG_KEYFRAME,
  MAX_BUNDLE_V4_BYTES,
  MAX_BUNDLE_V4_ITEMS,
  TRACK_AUDIO,
  encodeCallV4Bundle,
  peekCallV4Header,
  roomTagsEqual,
  trySenderTagFromPeer,
  type CallV4Nack,
  type TrackId,
} from './protocolV4.js'

const MAX_SUBSCRIPTION_ENTRIES = 64
const MAX_NACK_PACKETS_PER_SEC = 128

function routeKey(senderTag: number, trackId: TrackId): number {
  return (senderTag >>> 0) * 8 + trackId
}

/** Exact collision-free 40-bit integer key for `(seq, fragIndex)` since `fragIndex < 256` (`MAX_VIDEO_V4_BYTES / CHUNK_V4 <= 239`). */
function packetCacheKey(seq: number, fragIndex: number): number {
  return (seq >>> 0) * 256 + (fragIndex & 0xff)
}

interface PacketQueue {
  items: Uint8Array[]
  head: number
}

function queueLen(q: PacketQueue): number {
  return q.items.length - q.head
}

function queueShift(q: PacketQueue): Uint8Array | undefined {
  if (q.head >= q.items.length) return undefined
  const item = q.items[q.head++]
  if (q.head >= q.items.length) {
    q.items.length = 0
    q.head = 0
  } else if (q.head >= 32 && q.head * 2 >= q.items.length) {
    q.items = q.items.slice(q.head)
    q.head = 0
  }
  return item
}

export interface ForwarderSubscriptionEntry {
  senderTag: number
  senderPeer?: string
  tracks: readonly TrackId[]
}

export interface CallForwarderOptions {
  roomTag: Uint8Array
  sendDatagram: (dst: string, payload: Uint8Array) => Promise<void>
  onUpstreamDemand?: (senderTag: number, tracks: readonly TrackId[]) => void
  onKeyframeNeeded?: (senderTag: number, trackId: TrackId) => void
  onOverloadChange?: (overloaded: boolean) => void
  cacheTtlMs?: number
  maxCacheBytes?: number
  maxCachePackets?: number
  maxSubscriberQueuePackets?: number
  maxAudioQueuePacketsPerSubscriber?: number
  maxAudioSubscriptionsPerPeer?: number
  maxConcurrentAudioSpeakers?: number
  audioSpeakerTtlMs?: number
  /** Coalesce window in ms for cross-speaker opaque IC4B audio bundling (0 disables bundling). */
  audioBundleWindowMs?: number
  maxAudioBundleBytes?: number
  /** When true (and audioBundleWindowMs > 0), bundle audio for all subscribers without per-peer opt-in. */
  bundleAllSubscribers?: boolean
  /** Optional rolling 1s egress caps that flip `overloaded` with hysteresis so topology can spill load. */
  maxOutBytesPerSec?: number
  maxOutPacketsPerSec?: number
  overloadRecoveryMs?: number
  keyframeCooldownMs?: number
}

export interface CallForwarderStats {
  inPackets: number
  inBytes: number
  outPackets: number
  outBytes: number
  nacksServedLocally: number
  droppedDiscardable: number
  droppedBackpressure: number
  droppedAudioBackpressure: number
  droppedAudioSpeakerCap: number
  audioBundlesSent: number
  audioFramesBundled: number
  keyframesCoalesced: number
  cachePackets: number
  cacheBytes: number
  overloaded: boolean
  outBytesPerSec: number
  outPacketsPerSec: number
}

interface CachedDatagram {
  createdAt: number
  payload: Uint8Array
}

/**
 * Embedded pure-P2P selective forwarder for encrypted IC04 datagrams.
 * Runs inside eligible foreground desktop participants without decrypting or transcoding relayed media.
 * Supports bounded audio backpressure, per-listener/concurrent audio caps, overload detection,
 * and blind cross-speaker IC4B tick bundling.
 */
export class CallForwarder {
  private readonly roomTag: Uint8Array
  private readonly sendDatagram: (dst: string, payload: Uint8Array) => Promise<void>
  private readonly onUpstreamDemand?: (senderTag: number, tracks: readonly TrackId[]) => void
  private readonly onKeyframeNeeded?: (senderTag: number, trackId: TrackId) => void
  private readonly onOverloadChange?: (overloaded: boolean) => void
  private readonly cacheTtlMs: number
  private readonly maxCacheBytes: number
  private readonly maxCachePackets: number
  private readonly maxSubscriberQueuePackets: number
  private readonly maxAudioQueuePacketsPerSubscriber: number
  private readonly maxAudioSubscriptionsPerPeer: number
  private readonly maxConcurrentAudioSpeakers: number
  private readonly audioSpeakerTtlMs: number
  private readonly audioBundleWindowMs: number
  private readonly maxAudioBundleBytes: number
  private readonly bundleAllSubscribers: boolean
  private readonly maxOutBytesPerSec: number
  private readonly maxOutPacketsPerSec: number
  private readonly overloadRecoveryMs: number
  private readonly keyframeCooldownMs: number

  // subscriberPeer -> Map<senderTag, Set<TrackId>>
  private subscriberWants = new Map<string, Map<number, Set<TrackId>>>()
  // numeric routeKey (senderTag * 8 + trackId) -> Set<subscriberPeer>
  private routes = new Map<number, Set<string>>()
  // senderTag -> sorted TrackId[] currently demanded upstream
  private upstream = new Map<number, TrackId[]>()

  // Bounded raw datagram cache for local hop-by-hop NACK repair (zero-string-alloc numeric keys + ring eviction).
  private cacheByRoute = new Map<number, Map<number, CachedDatagram>>()
  private cacheRingRoute: Float64Array
  private cacheRingPkt: Float64Array
  private cacheRingTime: Float64Array
  private cacheRingCap: number
  private cacheHead = 0
  private cacheCount = 0
  private cacheBytes = 0
  private lastCachePrune = -Infinity

  // Per-subscriber bounded O(1) audio & video queues (audio is always prioritized ahead of video).
  private audioQueues = new Map<string, PacketQueue>()
  private audioPumping = new Set<string>()
  private videoQueues = new Map<string, PacketQueue>()
  private videoPumping = new Set<string>()

  // Cross-speaker opaque IC4B audio bundling state per subscriber (reused across ticks).
  private bundleCapable = new Set<string>()
  private audioBundles = new Map<string, { packets: Uint8Array[]; bytes: number }>()
  private pendingBundleFrames = 0
  private bundleTimer?: ReturnType<typeof setTimeout>

  // Active concurrent audio speakers seen on ingress (flood protection).
  private activeAudioSpeakers = new Map<number, number>()

  // Rolling 1-second egress budget & overload hysteresis.
  private rateWindowStart = 0
  private rateWindowBytes = 0
  private rateWindowPackets = 0
  private lastOutAt = 0
  private lastOutBytesPerSec = 0
  private lastOutPacketsPerSec = 0
  private overloaded = false
  private overloadedUntil = 0

  private lastKeyframeAt = new Map<number, number>()
  private nackWindows = new Map<string, { windowStart: number; count: number }>()

  private metrics = {
    inPackets: 0,
    inBytes: 0,
    outPackets: 0,
    outBytes: 0,
    nacksServedLocally: 0,
    droppedDiscardable: 0,
    droppedBackpressure: 0,
    droppedAudioBackpressure: 0,
    droppedAudioSpeakerCap: 0,
    audioBundlesSent: 0,
    audioFramesBundled: 0,
    keyframesCoalesced: 0,
  }

  constructor(options: CallForwarderOptions) {
    this.roomTag = options.roomTag
    this.sendDatagram = options.sendDatagram
    this.onUpstreamDemand = options.onUpstreamDemand
    this.onKeyframeNeeded = options.onKeyframeNeeded
    this.onOverloadChange = options.onOverloadChange
    this.cacheTtlMs = options.cacheTtlMs ?? 250
    this.maxCacheBytes = options.maxCacheBytes ?? 2 * 1024 * 1024
    this.maxCachePackets = options.maxCachePackets ?? 2048
    this.maxSubscriberQueuePackets = options.maxSubscriberQueuePackets ?? 128
    this.maxAudioQueuePacketsPerSubscriber = Math.max(1, options.maxAudioQueuePacketsPerSubscriber ?? 24)
    this.maxAudioSubscriptionsPerPeer = Math.max(1, options.maxAudioSubscriptionsPerPeer ?? MAX_SUBSCRIPTION_ENTRIES)
    this.maxConcurrentAudioSpeakers = Math.max(1, options.maxConcurrentAudioSpeakers ?? Number.POSITIVE_INFINITY)
    this.audioSpeakerTtlMs = Math.max(100, options.audioSpeakerTtlMs ?? 450)
    this.audioBundleWindowMs = Math.max(0, options.audioBundleWindowMs ?? 0)
    this.maxAudioBundleBytes = Math.min(MAX_BUNDLE_V4_BYTES, Math.max(256, options.maxAudioBundleBytes ?? MAX_BUNDLE_V4_BYTES))
    this.bundleAllSubscribers = options.bundleAllSubscribers ?? false
    this.maxOutBytesPerSec = options.maxOutBytesPerSec ?? Number.POSITIVE_INFINITY
    this.maxOutPacketsPerSec = options.maxOutPacketsPerSec ?? Number.POSITIVE_INFINITY
    this.overloadRecoveryMs = Math.max(500, options.overloadRecoveryMs ?? 5000)
    this.keyframeCooldownMs = options.keyframeCooldownMs ?? 500
    this.cacheRingCap = Math.max(16, this.maxCachePackets)
    this.cacheRingRoute = new Float64Array(this.cacheRingCap)
    this.cacheRingPkt = new Float64Array(this.cacheRingCap)
    this.cacheRingTime = new Float64Array(this.cacheRingCap)
  }

  setSubscriberBundleSupport(subscriberPeer: string, supported: boolean) {
    if (supported) this.bundleCapable.add(subscriberPeer)
    else {
      this.bundleCapable.delete(subscriberPeer)
      const pending = this.audioBundles.get(subscriberPeer)
      if (pending) {
        this.pendingBundleFrames = Math.max(0, this.pendingBundleFrames - pending.packets.length)
        this.audioBundles.delete(subscriberPeer)
      }
    }
  }

  isOverloaded(now = performance.now()): boolean {
    this.rollRateWindow(now)
    return this.overloaded
  }

  stats(): CallForwarderStats {
    return {
      ...this.metrics,
      cachePackets: this.cacheCount,
      cacheBytes: this.cacheBytes,
      overloaded: this.overloaded,
      outBytesPerSec: Math.max(this.lastOutBytesPerSec, this.rateWindowBytes),
      outPacketsPerSec: Math.max(this.lastOutPacketsPerSec, this.rateWindowPackets),
    }
  }

  upstreamTracks(senderTag: number): TrackId[] {
    return [...(this.upstream.get(senderTag >>> 0) ?? [])]
  }

  subscribersFor(senderTag: number, trackId: TrackId): string[] {
    return [...(this.routes.get(routeKey(senderTag, trackId)) ?? [])]
  }

  setSubscriptions(subscriberPeer: string, entries: readonly ForwarderSubscriptionEntry[]) {
    const affectedSenders = new Set<number>()
    const previous = this.subscriberWants.get(subscriberPeer)
    if (previous) {
      for (const [senderTag, tracks] of previous) {
        affectedSenders.add(senderTag)
        for (const trackId of tracks) {
          const key = routeKey(senderTag, trackId)
          const set = this.routes.get(key)
          set?.delete(subscriberPeer)
          if (set && set.size === 0) this.routes.delete(key)
        }
      }
    }

    const next = new Map<number, Set<TrackId>>()
    let audioSubsCount = 0
    for (const entry of entries.slice(0, MAX_SUBSCRIPTION_ENTRIES)) {
      const tag = entry.senderTag >>> 0
      if (!entry.tracks.length) continue
      let set = next.get(tag)
      for (const trackId of entry.tracks) {
        if (trackId === TRACK_AUDIO) {
          const alreadyHasAudio = set?.has(TRACK_AUDIO) ?? false
          if (!alreadyHasAudio) {
            if (audioSubsCount >= this.maxAudioSubscriptionsPerPeer) continue
            audioSubsCount++
          }
        }
        affectedSenders.add(tag)
        if (!set) {
          set = new Set<TrackId>()
          next.set(tag, set)
        }
        set.add(trackId)
        const key = routeKey(tag, trackId)
        let peers = this.routes.get(key)
        if (!peers) {
          peers = new Set<string>()
          this.routes.set(key, peers)
        }
        peers.add(subscriberPeer)
      }
    }

    if (next.size > 0) this.subscriberWants.set(subscriberPeer, next)
    else this.subscriberWants.delete(subscriberPeer)

    this.reconcileUpstream(affectedSenders)
  }

  removeSubscriber(subscriberPeer: string) {
    this.setSubscriptions(subscriberPeer, [])
    this.audioQueues.delete(subscriberPeer)
    this.audioPumping.delete(subscriberPeer)
    this.videoQueues.delete(subscriberPeer)
    this.videoPumping.delete(subscriberPeer)
    this.bundleCapable.delete(subscriberPeer)
    const pending = this.audioBundles.get(subscriberPeer)
    if (pending) {
      this.pendingBundleFrames = Math.max(0, this.pendingBundleFrames - pending.packets.length)
      this.audioBundles.delete(subscriberPeer)
    }
    this.nackWindows.delete(subscriberPeer)
  }

  private rollRateWindow(now: number) {
    if (this.rateWindowStart === 0) {
      this.rateWindowStart = now
      return
    }
    const elapsed = now - this.rateWindowStart
    if (elapsed >= 1000) {
      if (this.lastOutAt > 0 && now - this.lastOutAt >= 1000) {
        this.lastOutBytesPerSec = 0
        this.lastOutPacketsPerSec = 0
      } else {
        const scale = 1000 / Math.max(1000, elapsed)
        this.lastOutBytesPerSec = Math.round(this.rateWindowBytes * scale)
        this.lastOutPacketsPerSec = Math.round(this.rateWindowPackets * scale)
      }
      this.rateWindowStart = now
      this.rateWindowBytes = 0
      this.rateWindowPackets = 0
      if (
        this.overloaded
        && now >= this.overloadedUntil
        && this.lastOutBytesPerSec <= this.maxOutBytesPerSec * 0.7
        && this.lastOutPacketsPerSec <= this.maxOutPacketsPerSec * 0.7
      ) {
        this.overloaded = false
        this.onOverloadChange?.(false)
      }
    }
  }

  private recordOut(bytes: number, now = performance.now()) {
    this.metrics.outPackets++
    this.metrics.outBytes += bytes
    this.rollRateWindow(now)
    this.lastOutAt = now
    this.rateWindowPackets++
    this.rateWindowBytes += bytes
    if (
      this.rateWindowBytes > this.maxOutBytesPerSec
      || this.rateWindowPackets > this.maxOutPacketsPerSec
    ) {
      const was = this.overloaded
      this.overloaded = true
      this.overloadedUntil = now + this.overloadRecoveryMs
      if (!was) this.onOverloadChange?.(true)
    }
  }

  private allowAudioSpeaker(senderTag: number, now: number): boolean {
    if (!Number.isFinite(this.maxConcurrentAudioSpeakers)) return true
    const tag = senderTag >>> 0
    if (this.activeAudioSpeakers.has(tag)) {
      this.activeAudioSpeakers.set(tag, now)
      return true
    }
    for (const [k, seenAt] of this.activeAudioSpeakers) {
      if (now - seenAt > this.audioSpeakerTtlMs) this.activeAudioSpeakers.delete(k)
    }
    if (this.activeAudioSpeakers.size >= this.maxConcurrentAudioSpeakers) {
      this.metrics.droppedAudioSpeakerCap++
      return false
    }
    this.activeAudioSpeakers.set(tag, now)
    return true
  }

  private async pumpAudio(dst: string, queue: PacketQueue, first: Uint8Array, now: number): Promise<void> {
    try {
      let next: Uint8Array | undefined = first
      while (next !== undefined && this.subscriberWants.has(dst)) {
        this.recordOut(next.byteLength, now)
        await this.sendDatagram(dst, next)
        next = queueShift(queue)
      }
    } catch {
      // Per-subscriber failure must never stall other subscribers.
    } finally {
      this.audioPumping.delete(dst)
    }
  }

  private async pumpVideo(dst: string, queue: PacketQueue, first: Uint8Array, now: number): Promise<void> {
    try {
      let next: Uint8Array | undefined = first
      while (next !== undefined && this.subscriberWants.has(dst)) {
        this.recordOut(next.byteLength, now)
        await this.sendDatagram(dst, next)
        next = queueShift(queue)
      }
    } catch {
      // Per-subscriber failure must never stall other subscribers.
    } finally {
      this.videoPumping.delete(dst)
    }
  }

  private enqueueAudioPacket(dst: string, payload: Uint8Array, now: number): Promise<void> | null {
    let queue = this.audioQueues.get(dst)
    if (!queue) {
      queue = { items: [], head: 0 }
      this.audioQueues.set(dst, queue)
    }
    if (!this.audioPumping.has(dst) && queue.head === queue.items.length) {
      this.audioPumping.add(dst)
      return this.pumpAudio(dst, queue, payload, now)
    }
    if (queueLen(queue) >= this.maxAudioQueuePacketsPerSubscriber) {
      // Head-drop oldest audio packet so listener always receives freshest speech under stall.
      queueShift(queue)
      this.metrics.droppedAudioBackpressure++
    }
    queue.items.push(payload)
    if (this.audioPumping.has(dst)) return null
    this.audioPumping.add(dst)
    return this.pumpAudio(dst, queue, queueShift(queue)!, now)
  }

  private scheduleBundleFlush() {
    if (this.bundleTimer !== undefined || this.audioBundleWindowMs <= 0) return
    this.bundleTimer = setTimeout(() => {
      this.bundleTimer = undefined
      void this.flushAudioBundles()
    }, this.audioBundleWindowMs)
  }

  /** Flushes queued cross-speaker opaque IC04 audio frames as IC4B bundles (or raw IC04 when count === 1). */
  async flushAudioBundles(targetDst?: string, now = performance.now()): Promise<number> {
    if (!targetDst && this.bundleTimer !== undefined) {
      clearTimeout(this.bundleTimer)
      this.bundleTimer = undefined
    }
    if (this.pendingBundleFrames === 0) return 0

    let flushedDatagrams = 0
    let jobs: Promise<void>[] | undefined

    const flushOne = (dst: string, pending: { packets: Uint8Array[]; bytes: number }) => {
      const count = pending.packets.length
      if (count === 0) return
      this.pendingBundleFrames = Math.max(0, this.pendingBundleFrames - count)
      if (!this.subscriberWants.has(dst)) {
        pending.packets.length = 0
        pending.bytes = 13
        return
      }
      const outDatagrams = count === 1
        ? [pending.packets[0]]
        : encodeCallV4Bundle(this.roomTag, pending.packets, this.maxAudioBundleBytes)
      pending.packets.length = 0
      pending.bytes = 13
      if (count >= 2) {
        this.metrics.audioBundlesSent += outDatagrams.length
        this.metrics.audioFramesBundled += count
      }
      for (let i = 0; i < outDatagrams.length; i++) {
        flushedDatagrams++
        const job = this.enqueueAudioPacket(dst, outDatagrams[i], now)
        if (job) {
          if (!jobs) jobs = []
          jobs.push(job)
        }
      }
    }

    if (targetDst) {
      const pending = this.audioBundles.get(targetDst)
      if (pending) flushOne(targetDst, pending)
    } else {
      for (const [dst, pending] of this.audioBundles) {
        if (pending.packets.length > 0) flushOne(dst, pending)
      }
    }
    if (jobs) await Promise.allSettled(jobs)
    return flushedDatagrams
  }

  private reconcileUpstream(senders: Iterable<number>) {
    for (const senderTag of senders) {
      const tracks: TrackId[] = []
      for (const trackId of [1, 2, 3, 4] as const) {
        const subs = this.routes.get(routeKey(senderTag, trackId))
        if (subs && subs.size > 0) tracks.push(trackId)
      }
      const prev = this.upstream.get(senderTag) ?? []
      const changed = prev.length !== tracks.length || prev.some((t, i) => t !== tracks[i])
      if (!changed) continue
      if (tracks.length > 0) this.upstream.set(senderTag, tracks)
      else this.upstream.delete(senderTag)
      this.onUpstreamDemand?.(senderTag, tracks)
    }
  }

  private popOldestCache() {
    if (this.cacheCount === 0) return
    const idx = this.cacheHead
    const rKey = this.cacheRingRoute[idx]
    const pKey = this.cacheRingPkt[idx]
    this.cacheHead = idx + 1 >= this.cacheRingCap ? 0 : idx + 1
    this.cacheCount--
    const perRoute = this.cacheByRoute.get(rKey)
    if (perRoute) {
      const removed = perRoute.get(pKey)
      if (removed) {
        this.cacheBytes -= removed.payload.byteLength
        perRoute.delete(pKey)
        if (perRoute.size === 0) this.cacheByRoute.delete(rKey)
      }
    }
  }

  private pruneCache(now: number) {
    this.lastCachePrune = now
    while (this.cacheCount > 0 && now - this.cacheRingTime[this.cacheHead] > this.cacheTtlMs) {
      this.popOldestCache()
    }
    while (this.cacheCount > this.maxCachePackets || this.cacheBytes > this.maxCacheBytes) {
      this.popOldestCache()
    }
  }

  private rememberPacket(rKey: number, seq: number, fragIndex: number, payload: Uint8Array, now: number) {
    const pKey = packetCacheKey(seq, fragIndex)
    let perRoute = this.cacheByRoute.get(rKey)
    if (perRoute?.has(pKey)) return
    if (this.cacheCount >= this.cacheRingCap) {
      this.popOldestCache()
    }
    if (!perRoute) {
      perRoute = new Map<number, CachedDatagram>()
      this.cacheByRoute.set(rKey, perRoute)
    }
    perRoute.set(pKey, { createdAt: now, payload })
    const slot = (this.cacheHead + this.cacheCount) % this.cacheRingCap
    this.cacheRingRoute[slot] = rKey
    this.cacheRingPkt[slot] = pKey
    this.cacheRingTime[slot] = now
    this.cacheCount++
    this.cacheBytes += payload.byteLength
    if (
      this.cacheCount > this.maxCachePackets
      || this.cacheBytes > this.maxCacheBytes
      || now - this.lastCachePrune >= 25
      || now < this.lastCachePrune
    ) {
      this.pruneCache(now)
    }
  }

  /** Coalesces bursts of downstream keyframe requests into bounded upstream PLIs. */
  handleKeyframeRequest(senderTag: number, trackId: TrackId, now = performance.now()): boolean {
    const key = routeKey(senderTag, trackId)
    const last = this.lastKeyframeAt.get(key)
    if (last !== undefined && now - last < this.keyframeCooldownMs) {
      this.metrics.keyframesCoalesced++
      return false
    }
    this.lastKeyframeAt.set(key, now)
    this.onKeyframeNeeded?.(senderTag >>> 0, trackId)
    return true
  }

  /** Answers rate-limited downstream fragment NACKs directly from local cache without hitting the publisher. */
  async handleNack(subscriberPeer: string, nack: CallV4Nack, now = performance.now()): Promise<number> {
    if (now - this.lastCachePrune >= 25 || now < this.lastCachePrune) {
      this.pruneCache(now)
    }
    const rKey = routeKey(nack.senderTag, nack.trackId)
    const route = this.routes.get(rKey)
    if (!route || !route.has(subscriberPeer)) return 0
    const perRoute = this.cacheByRoute.get(rKey)
    if (!perRoute || perRoute.size === 0) return 0
    let window = this.nackWindows.get(subscriberPeer)
    if (!window || now - window.windowStart >= 1000) {
      window = { windowStart: now, count: 0 }
      this.nackWindows.set(subscriberPeer, window)
    }
    let sent = 0
    const missing = nack.missing.length <= 2 ? nack.missing : [...new Set(nack.missing)]
    let prevFrag = -1
    for (let i = 0; i < missing.length; i++) {
      const fragIndex = missing[i]
      if (nack.missing.length <= 2 && fragIndex === prevFrag) continue
      prevFrag = fragIndex
      if (window.count >= MAX_NACK_PACKETS_PER_SEC) break
      const cached = perRoute.get(packetCacheKey(nack.seq, fragIndex))
      if (!cached || now - cached.createdAt > this.cacheTtlMs) continue
      try {
        window.count++
        await this.sendDatagram(subscriberPeer, cached.payload)
        sent++
        this.metrics.nacksServedLocally++
        this.recordOut(cached.payload.byteLength, now)
      } catch {
        break
      }
    }
    return sent
  }

  /** Zero-copy blind datagram forwarding with depth-2 sender binding, encryption check, audio priority + AQM, and optional IC4B bundling. */
  async ingestDatagram(fromPeer: string, packet: Uint8Array, now = performance.now()): Promise<number> {
    const header = peekCallV4Header(packet)
    if (!header || !roomTagsEqual(header.roomTag, this.roomTag)) return 0
    if ((header.flags & FLAG_ENCRYPTED) === 0) return 0
    // Depth-2 invariant: a participant helper only forwards frames received directly from the sender peer.
    const ingressTag = trySenderTagFromPeer(fromPeer)
    if (ingressTag === null || ingressTag !== (header.senderTag >>> 0)) return 0
    this.metrics.inPackets++
    this.metrics.inBytes += packet.byteLength

    const rKey = routeKey(header.senderTag, header.trackId)
    const isAudio = header.trackId === TRACK_AUDIO
    if (!isAudio) {
      this.rememberPacket(rKey, header.seq, header.fragIndex, packet, now)
    }

    const route = this.routes.get(rKey)
    if (!route || route.size === 0) return 0

    if (isAudio && !this.allowAudioSpeaker(header.senderTag, now)) {
      return 0
    }

    const isKeyframe = (header.flags & FLAG_KEYFRAME) !== 0
    const isDiscardable = (header.flags & FLAG_DISCARDABLE) !== 0
    const aqmThreshold = Math.max(0, Math.floor(this.maxSubscriberQueuePackets * 0.6))

    let forwarded = 0
    let jobs: Promise<void>[] | undefined
    for (const dst of route) {
      // Loop prevention: never echo back to ingress peer.
      if (dst === fromPeer) continue

      if (isAudio) {
        forwarded++
        if (this.audioBundleWindowMs > 0 && (this.bundleAllSubscribers || this.bundleCapable.has(dst))) {
          let pending = this.audioBundles.get(dst)
          const addedBytes = 2 + packet.byteLength
          if (
            pending
            && pending.packets.length > 0
            && (pending.packets.length >= MAX_BUNDLE_V4_ITEMS || pending.bytes + addedBytes > this.maxAudioBundleBytes)
          ) {
            if (!jobs) jobs = []
            jobs.push(this.flushAudioBundles(dst, now).then(() => {}))
          }
          if (!pending) {
            pending = { packets: [], bytes: 13 }
            this.audioBundles.set(dst, pending)
          }
          pending.packets.push(packet)
          pending.bytes += addedBytes
          this.pendingBundleFrames++
          this.scheduleBundleFlush()
          continue
        }
        // Bounded per-subscriber audio pump (always ahead of video, never unbounded).
        const job = this.enqueueAudioPacket(dst, packet, now)
        if (job) {
          if (!jobs) jobs = []
          jobs.push(job)
        }
        continue
      }

      let queue = this.videoQueues.get(dst)
      if (!queue) {
        queue = { items: [], head: 0 }
        this.videoQueues.set(dst, queue)
      }
      const busy = this.videoPumping.has(dst)
      if (!busy && queue.head === queue.items.length) {
        forwarded++
        this.videoPumping.add(dst)
        if (!jobs) jobs = []
        jobs.push(this.pumpVideo(dst, queue, packet, now))
        continue
      }
      const qLen = queueLen(queue)

      // Active queue management under real subscriber congestion:
      // 1) Shed discardable temporal frames first; 2) shed deltas when full; 3) always preserve keyframes.
      if (busy && isDiscardable && qLen >= aqmThreshold) {
        this.metrics.droppedDiscardable++
        continue
      }
      if (busy && !isKeyframe && qLen >= this.maxSubscriberQueuePackets) {
        this.metrics.droppedBackpressure++
        continue
      }
      if (isKeyframe && qLen >= this.maxSubscriberQueuePackets * 2) {
        queueShift(queue)
      }

      forwarded++
      queue.items.push(packet)
      if (!busy) {
        this.videoPumping.add(dst)
        if (!jobs) jobs = []
        jobs.push(this.pumpVideo(dst, queue, queueShift(queue)!, now))
      }
    }

    if (jobs) await Promise.allSettled(jobs)
    return forwarded
  }

  clear() {
    if (this.bundleTimer !== undefined) {
      clearTimeout(this.bundleTimer)
      this.bundleTimer = undefined
    }
    this.subscriberWants.clear()
    this.routes.clear()
    this.upstream.clear()
    this.cacheByRoute.clear()
    this.cacheHead = 0
    this.cacheCount = 0
    this.cacheBytes = 0
    this.lastCachePrune = -Infinity
    this.audioQueues.clear()
    this.audioPumping.clear()
    this.videoQueues.clear()
    this.videoPumping.clear()
    this.bundleCapable.clear()
    this.audioBundles.clear()
    this.pendingBundleFrames = 0
    this.activeAudioSpeakers.clear()
    this.lastKeyframeAt.clear()
    this.nackWindows.clear()
    this.overloaded = false
    this.overloadedUntil = 0
    this.rateWindowStart = 0
    this.rateWindowBytes = 0
    this.rateWindowPackets = 0
    this.lastOutAt = 0
    this.lastOutBytesPerSec = 0
    this.lastOutPacketsPerSec = 0
  }
}
