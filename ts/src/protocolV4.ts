import { sha256 } from '@noble/hashes/sha2.js'

/**
 * IC04: Multi-track, receiver-subscribed, E2EE-capable media framing over FIPS datagrams.
 *
 * Fixed 36-byte big-endian header:
 *   [0..4]   magic "IC04"
 *   [4..12]  roomTag (8B SHA-256 prefix of room ID)
 *   [12..16] senderTag (u32 from sender's ephemeral FIPS pubkey)
 *   [16]     trackId (1=audio, 2=video_low, 3=video_high, 4=screen)
 *   [17]     flags (bit0=keyframe, bit1=discardable, bit2=encrypted; no speaking/VAD bit)
 *   [18..20] keyEpoch (u16)
 *   [20..24] seq (u32 per sender+trackId)
 *   [24..32] timestampUs (u64)
 *   [32..34] fragIndex (u16)
 *   [34..36] fragCount (u16)
 *   [36..]   chunk payload (<= 1100 bytes)
 */
export const HEADER_V4 = 36
export const CHUNK_V4 = 1100
export const MAX_AUDIO_V4_BYTES = 1320 // 1275 Opus + 16 AEAD tag headroom
export const MAX_VIDEO_V4_BYTES = 262176 // 262144 H.264 + 16 AEAD tag headroom

/**
 * IC4B: Cross-speaker opaque IC04 bundle envelope for same-tick helper fanout.
 * Packs multiple already-encrypted IC04 datagrams into one outer datagram without
 * decrypting or modifying inner frames (100% blind SFrame E2EE).
 *
 * Fixed 13-byte header + length-prefixed opaque IC04 packets:
 *   [0..4]   magic "IC4B"
 *   [4..12]  roomTag (8B)
 *   [12]     count (1..32)
 *   [13..]   repeated count times: [2B len BE][len bytes raw IC04 packet]
 */
export const BUNDLE_V4_HEADER = 13
export const MAX_BUNDLE_V4_BYTES = 1180
export const MAX_BUNDLE_V4_ITEMS = 32

export const TRACK_AUDIO = 1 as const
export const TRACK_VIDEO_LOW = 2 as const
export const TRACK_VIDEO_HIGH = 3 as const
export const TRACK_SCREEN = 4 as const
export type TrackId = 1 | 2 | 3 | 4

export const FLAG_KEYFRAME = 0x01
export const FLAG_DISCARDABLE = 0x02
export const FLAG_ENCRYPTED = 0x04
const VALID_FLAGS_MASK = FLAG_KEYFRAME | FLAG_DISCARDABLE | FLAG_ENCRYPTED

const U32 = 0x100000000
const FRAME_TTL_MS = 250
const NACK_DELAY_MS = 40
const NACK_RETRY_MS = 50
const MAX_NACK_ATTEMPTS = 2
const encoder = new TextEncoder()

export interface CallV4Header {
  roomTag: Uint8Array
  senderTag: number
  trackId: TrackId
  flags: number
  keyEpoch: number
  seq: number
  timestampUs: number
}

export interface CallV4PacketHeader extends CallV4Header {
  fragIndex: number
  fragCount: number
}

export interface CallV4Frame extends CallV4Header {
  payload: Uint8Array
}

export interface CallV4Nack {
  senderTag: number
  trackId: TrackId
  seq: number
  missing: number[]
}

export function isValidTrackId(trackId: number): trackId is TrackId {
  return trackId === TRACK_AUDIO || trackId === TRACK_VIDEO_LOW || trackId === TRACK_VIDEO_HIGH || trackId === TRACK_SCREEN
}

export function computeRoomTag(roomId: string): Uint8Array {
  return sha256(encoder.encode(`iris-call-v4-room:${roomId}`)).subarray(0, 8)
}

function hexNibble(code: number): number {
  if (code >= 48 && code <= 57) return code - 48
  if (code >= 97 && code <= 102) return code - 87
  if (code >= 65 && code <= 70) return code - 55
  return -1
}

export function trySenderTagFromPeer(canonicalPeer: string): number | null {
  let start = 0
  let end = canonicalPeer.length
  while (start < end && canonicalPeer.charCodeAt(start) <= 32) start++
  while (end > start && canonicalPeer.charCodeAt(end - 1) <= 32) end--
  const len = end - start
  const off = len === 66 ? start + 2 : len === 64 ? start : -1
  if (off < 0) return null
  let val = 0
  for (let i = 0; i < 8; i++) {
    const n = hexNibble(canonicalPeer.charCodeAt(off + i))
    if (n < 0) return null
    val = (val << 4) | n
  }
  return val >>> 0
}

export function senderTagFromPeer(canonicalPeer: string): number {
  const parsed = trySenderTagFromPeer(canonicalPeer)
  if (parsed !== null) return parsed
  const hex = canonicalPeer.length === 66 ? canonicalPeer.slice(2, 10) : canonicalPeer.slice(0, 8)
  return (parseInt(hex, 16) >>> 0)
}

export function roomTagsEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== 8 || b.length !== 8) return false
  for (let i = 0; i < 8; i++) if (a[i] !== b[i]) return false
  return true
}

function writeU32(out: Uint8Array, offset: number, value: number) {
  out[offset] = value >>> 24
  out[offset + 1] = (value >>> 16) & 0xff
  out[offset + 2] = (value >>> 8) & 0xff
  out[offset + 3] = value & 0xff
}

function readU32(bytes: Uint8Array, offset: number): number {
  return ((bytes[offset] << 24) | (bytes[offset + 1] << 16) | (bytes[offset + 2] << 8) | bytes[offset + 3]) >>> 0
}

/** Build the 32-byte authenticated header prefix used as AEAD AAD. */
export function buildCallV4Aad(header: CallV4Header): Uint8Array {
  const aad = new Uint8Array(32)
  aad[0] = 73; aad[1] = 67; aad[2] = 48; aad[3] = 52 // "IC04"
  aad.set(header.roomTag, 4)
  writeU32(aad, 12, header.senderTag >>> 0)
  aad[16] = header.trackId
  aad[17] = header.flags & VALID_FLAGS_MASK
  aad[18] = (header.keyEpoch >>> 8) & 0xff
  aad[19] = header.keyEpoch & 0xff
  writeU32(aad, 20, header.seq >>> 0)
  writeU32(aad, 24, Math.floor(header.timestampUs / U32))
  writeU32(aad, 28, header.timestampUs >>> 0)
  return aad
}

export function isCallV4Packet(packet: Uint8Array): boolean {
  return packet.length > HEADER_V4 && packet[0] === 73 && packet[1] === 67 && packet[2] === 48 && packet[3] === 52
}

export function isCallV4Bundle(packet: Uint8Array): boolean {
  return packet.length > BUNDLE_V4_HEADER + 2 && packet[0] === 73 && packet[1] === 67 && packet[2] === 52 && packet[3] === 66
}

/**
 * Packs opaque encrypted IC04 packets into one or more bounded IC4B bundle datagrams.
 * Helpers call this on a tick boundary to turn k concurrent speakers into 1 outer send per listener.
 */
export function encodeCallV4Bundle(
  roomTag: Uint8Array,
  packets: readonly Uint8Array[],
  maxBytes = MAX_BUNDLE_V4_BYTES,
): Uint8Array[] {
  if (roomTag.length !== 8 || packets.length === 0) return []
  const cap = Math.max(BUNDLE_V4_HEADER + 2 + HEADER_V4 + 1, Math.min(MAX_BUNDLE_V4_BYTES, Math.floor(maxBytes)))
  const out: Uint8Array[] = []
  let batch: Uint8Array[] = []
  let batchBytes = BUNDLE_V4_HEADER

  const flush = () => {
    if (!batch.length) return
    const buf = new Uint8Array(batchBytes)
    buf[0] = 73; buf[1] = 67; buf[2] = 52; buf[3] = 66 // "IC4B"
    buf.set(roomTag, 4)
    buf[12] = batch.length
    let offset = BUNDLE_V4_HEADER
    for (const pkt of batch) {
      buf[offset] = (pkt.length >>> 8) & 0xff
      buf[offset + 1] = pkt.length & 0xff
      offset += 2
      buf.set(pkt, offset)
      offset += pkt.length
    }
    out.push(buf)
    batch = []
    batchBytes = BUNDLE_V4_HEADER
  }

  for (const pkt of packets) {
    if (!isCallV4Packet(pkt) || pkt.length > HEADER_V4 + CHUNK_V4) continue
    const needed = 2 + pkt.length
    if (BUNDLE_V4_HEADER + needed > cap) {
      // Oversized single packet cannot fit inside bundle cap; flush prior batch and skip.
      flush()
      continue
    }
    if (batch.length >= MAX_BUNDLE_V4_ITEMS || batchBytes + needed > cap) {
      flush()
    }
    batch.push(pkt)
    batchBytes += needed
  }
  flush()
  return out
}

/** Zero-copy unpacker returning subarray views of each inner IC04 packet. */
export function decodeCallV4Bundle(packet: Uint8Array, expectedRoomTag?: Uint8Array): Uint8Array[] | null {
  if (!isCallV4Bundle(packet) || packet.length > MAX_BUNDLE_V4_BYTES) return null
  if (expectedRoomTag && !roomTagsEqual(packet.subarray(4, 12), expectedRoomTag)) return null
  const count = packet[12]
  if (count === 0 || count > MAX_BUNDLE_V4_ITEMS) return null
  const items = new Array<Uint8Array>(count)
  let offset = BUNDLE_V4_HEADER
  for (let i = 0; i < count; i++) {
    if (offset + 2 > packet.length) return null
    const len = (packet[offset] << 8) | packet[offset + 1]
    offset += 2
    if (len <= HEADER_V4 || len > HEADER_V4 + CHUNK_V4 || offset + len > packet.length) return null
    const slice = packet.subarray(offset, offset + len)
    if (!isCallV4Packet(slice)) return null
    if (expectedRoomTag && !roomTagsEqual(slice.subarray(4, 12), expectedRoomTag)) return null
    items[i] = slice
    offset += len
  }
  if (offset !== packet.length) return null
  return items
}

/** Zero-copy blind header inspection for forwarders and demuxers. */
export function peekCallV4Header(packet: Uint8Array): CallV4PacketHeader | null {
  if (packet.length <= HEADER_V4 || packet.length > HEADER_V4 + CHUNK_V4) return null
  if (packet[0] !== 73 || packet[1] !== 67 || packet[2] !== 48 || packet[3] !== 52) return null
  const trackId = packet[16]
  const flags = packet[17]
  if (!isValidTrackId(trackId) || (flags & ~VALID_FLAGS_MASK) !== 0) return null
  const senderTag = readU32(packet, 12)
  const keyEpoch = (packet[18] << 8) | packet[19]
  const seq = readU32(packet, 20)
  const timestampUs = readU32(packet, 24) * U32 + readU32(packet, 28)
  const fragIndex = (packet[32] << 8) | packet[33]
  const fragCount = (packet[34] << 8) | packet[35]
  const max = trackId === TRACK_AUDIO ? MAX_AUDIO_V4_BYTES : MAX_VIDEO_V4_BYTES
  if (
    !Number.isSafeInteger(timestampUs)
    || fragCount === 0
    || fragCount > Math.ceil(max / CHUNK_V4)
    || fragIndex >= fragCount
    || (fragIndex < fragCount - 1 && packet.length !== HEADER_V4 + CHUNK_V4)
  ) {
    return null
  }
  return {
    roomTag: packet.subarray(4, 12),
    senderTag,
    trackId,
    flags,
    keyEpoch,
    seq,
    timestampUs,
    fragIndex,
    fragCount,
  }
}

export function encodeCallV4(frame: CallV4Frame): Uint8Array[] {
  const { roomTag, senderTag, trackId, flags, keyEpoch, seq, timestampUs, payload } = frame
  const max = trackId === TRACK_AUDIO ? MAX_AUDIO_V4_BYTES : MAX_VIDEO_V4_BYTES
  if (
    roomTag.length !== 8
    || !isValidTrackId(trackId)
    || (flags & ~VALID_FLAGS_MASK) !== 0
    || !Number.isInteger(keyEpoch) || keyEpoch < 0 || keyEpoch > 0xffff
    || !Number.isInteger(seq) || seq < 0 || seq > 0xffffffff
    || !Number.isSafeInteger(timestampUs) || timestampUs < 0
    || payload.length === 0 || payload.length > max
  ) {
    return []
  }
  const fragCount = Math.ceil(payload.length / CHUNK_V4)
  const tsHi = Math.floor(timestampUs / U32)
  const tsLo = timestampUs >>> 0
  const packets = new Array<Uint8Array>(fragCount)
  for (let index = 0; index < fragCount; index++) {
    const start = index * CHUNK_V4
    const end = Math.min(payload.length, start + CHUNK_V4)
    const packet = new Uint8Array(HEADER_V4 + (end - start))
    packet[0] = 73; packet[1] = 67; packet[2] = 48; packet[3] = 52
    packet.set(roomTag, 4)
    writeU32(packet, 12, senderTag >>> 0)
    packet[16] = trackId
    packet[17] = flags
    packet[18] = (keyEpoch >>> 8) & 0xff
    packet[19] = keyEpoch & 0xff
    writeU32(packet, 20, seq >>> 0)
    writeU32(packet, 24, tsHi)
    writeU32(packet, 28, tsLo)
    packet[32] = (index >>> 8) & 0xff
    packet[33] = index & 0xff
    packet[34] = (fragCount >>> 8) & 0xff
    packet[35] = fragCount & 0xff
    packet.set(payload.subarray(start, end), HEADER_V4)
    packets[index] = packet
  }
  return packets
}

interface PartialV4 {
  tKey: number
  created: number
  nackAt?: number
  attempts: number
  senderTag: number
  trackId: TrackId
  flags: number
  keyEpoch: number
  seq: number
  timestampUs: number
  count: number
  received: number
  bytes: number
  chunks: Array<Uint8Array | undefined>
  done?: boolean
}

function trackKeyNum(senderTag: number, trackId: TrackId): number {
  return (senderTag >>> 0) * 8 + trackId
}

const REPLAY_WINDOW = 256
const MAX_PARTIAL = 48
const MAX_COMPLETED = 512
const EXPIRE_INTERVAL_MS = 50

interface ReplayWindowState {
  highest: number
  bitmap: Uint32Array // 8 * 32 = 256 bits; bit k = (highest - k) seen
}

function shiftReplayLeft(bitmap: Uint32Array, shift: number) {
  if (shift >= REPLAY_WINDOW) {
    bitmap.fill(0)
    return
  }
  const wordShift = shift >>> 5
  const bitShift = shift & 31
  if (bitShift === 0) {
    for (let i = 7; i >= wordShift; i--) bitmap[i] = bitmap[i - wordShift]
  } else {
    const inv = 32 - bitShift
    for (let i = 7; i >= wordShift; i--) {
      const src = i - wordShift
      let v = (bitmap[src] << bitShift) >>> 0
      if (src > 0) v = (v | (bitmap[src - 1] >>> inv)) >>> 0
      bitmap[i] = v
    }
  }
  for (let i = 0; i < wordShift; i++) bitmap[i] = 0
}

/** Bounded multi-sender, multi-track fragment reassembler with local NACK tracking and O(1) 256-bit anti-replay. */
export class CallV4Receiver {
  // Zero-string-alloc partial video frame reassembly: tKey -> Map<seq, PartialV4>, ordered by insertion.
  private partialByTrack = new Map<number, Map<number, PartialV4>>()
  private partialOrder: PartialV4[] = []
  private partialOrderHead = 0
  private partialCount = 0
  // Zero-string-alloc completed frame tracker: per-track Set<seq> backed by a 512-slot ring buffer.
  private completedByTrack = new Map<number, Set<number>>()
  private completedTKey = new Float64Array(MAX_COMPLETED)
  private completedSeq = new Uint32Array(MAX_COMPLETED)
  private completedTime = new Float64Array(MAX_COMPLETED)
  private completedHead = 0
  private completedCount = 0
  private replay = new Map<number, ReplayWindowState>()
  private highest = new Map<number, number>()
  private first = new Map<number, number>()
  private lastNow = -Infinity
  private lastExpire = -Infinity

  constructor(private readonly roomTag: Uint8Array, private readonly deferReplayCommit = false) {}

  highestSeq(senderTag: number, trackId: TrackId): number | undefined {
    return this.highest.get(trackKeyNum(senderTag, trackId))
  }

  firstSeq(senderTag: number, trackId: TrackId): number | undefined {
    return this.first.get(trackKeyNum(senderTag, trackId))
  }

  private deletePartial(entry: PartialV4) {
    if (entry.done) return
    entry.done = true
    this.partialCount--
    const perTrack = this.partialByTrack.get(entry.tKey)
    if (perTrack) {
      perTrack.delete(entry.seq)
      if (perTrack.size === 0) this.partialByTrack.delete(entry.tKey)
    }
  }

  private compactPartialOrder() {
    while (this.partialOrderHead < this.partialOrder.length && this.partialOrder[this.partialOrderHead].done) {
      this.partialOrderHead++
    }
    if (this.partialOrderHead >= this.partialOrder.length) {
      this.partialOrder.length = 0
      this.partialOrderHead = 0
    } else if (this.partialOrderHead >= 32 && this.partialOrderHead * 2 >= this.partialOrder.length) {
      this.partialOrder = this.partialOrder.slice(this.partialOrderHead)
      this.partialOrderHead = 0
    }
  }

  private evictOldestPartial() {
    this.compactPartialOrder()
    if (this.partialOrderHead < this.partialOrder.length) {
      const oldest = this.partialOrder[this.partialOrderHead++]
      this.deletePartial(oldest)
      this.compactPartialOrder()
    }
  }

  resetTrack(senderTag: number, trackId: TrackId) {
    const tKey = trackKeyNum(senderTag, trackId)
    this.highest.delete(tKey)
    this.first.delete(tKey)
    this.replay.delete(tKey)
    const perTrack = this.partialByTrack.get(tKey)
    if (perTrack) {
      for (const entry of perTrack.values()) {
        if (!entry.done) {
          entry.done = true
          this.partialCount--
        }
      }
      this.partialByTrack.delete(tKey)
      this.compactPartialOrder()
    }
  }

  removeSender(senderTag: number) {
    const tag = senderTag >>> 0
    for (const tid of [1, 2, 3, 4] as const) {
      const tKey = trackKeyNum(tag, tid)
      this.replay.delete(tKey)
      this.highest.delete(tKey)
      this.first.delete(tKey)
      this.completedByTrack.delete(tKey)
      const perTrack = this.partialByTrack.get(tKey)
      if (perTrack) {
        for (const entry of perTrack.values()) {
          if (!entry.done) {
            entry.done = true
            this.partialCount--
          }
        }
        this.partialByTrack.delete(tKey)
      }
    }
    this.compactPartialOrder()
  }

  private isReplayed(tKey: number, uSeq: number): boolean {
    const state = this.replay.get(tKey)
    if (!state) return false
    const behind = (state.highest - uSeq) >>> 0
    if (behind === 0) return (state.bitmap[0] & 1) !== 0
    if (behind < 0x80000000) {
      if (behind >= REPLAY_WINDOW) return true
      return ((state.bitmap[behind >>> 5] >>> (behind & 31)) & 1) !== 0
    }
    return false
  }

  private hasCompleted(tKey: number, uSeq: number): boolean {
    const set = this.completedByTrack.get(tKey)
    return set !== undefined && set.has(uSeq)
  }

  private popOldestCompleted() {
    if (this.completedCount === 0) return
    const idx = this.completedHead
    const oldTKey = this.completedTKey[idx]
    const oldSeq = this.completedSeq[idx]
    this.completedHead = (idx + 1) & (MAX_COMPLETED - 1)
    this.completedCount--
    const set = this.completedByTrack.get(oldTKey)
    if (set) {
      set.delete(oldSeq)
      if (set.size === 0) this.completedByTrack.delete(oldTKey)
    }
  }

  /** Commit a frame to the anti-replay window only AFTER AEAD authentication succeeds. */
  acceptVerified(header: Pick<CallV4Header, 'senderTag' | 'trackId' | 'seq'>, now = performance.now()): boolean {
    const tKey = trackKeyNum(header.senderTag, header.trackId)
    const uSeq = header.seq >>> 0
    if (this.isReplayed(tKey, uSeq)) return false
    let state = this.replay.get(tKey)
    if (!state) {
      const bitmap = new Uint32Array(8)
      bitmap[0] = 1
      this.replay.set(tKey, { highest: uSeq, bitmap })
    } else {
      const ahead = (uSeq - state.highest) >>> 0
      if (ahead > 0 && ahead < 0x80000000) {
        shiftReplayLeft(state.bitmap, ahead)
        state.highest = uSeq
        state.bitmap[0] |= 1
      } else {
        const behind = (state.highest - uSeq) >>> 0
        if (behind < REPLAY_WINDOW) {
          state.bitmap[behind >>> 5] = (state.bitmap[behind >>> 5] | (1 << (behind & 31))) >>> 0
        }
      }
    }
    this.recordCompleted(tKey, uSeq, now)
    return true
  }

  private expire(now: number) {
    const monotonic = now >= this.lastNow
    if (monotonic) this.lastNow = now
    this.lastExpire = now
    if (this.partialCount > 0) {
      if (monotonic) {
        this.compactPartialOrder()
        while (this.partialOrderHead < this.partialOrder.length) {
          const entry = this.partialOrder[this.partialOrderHead]
          if (entry.done) {
            this.partialOrderHead++
            continue
          }
          if (now - entry.created > FRAME_TTL_MS) {
            this.partialOrderHead++
            this.deletePartial(entry)
          } else {
            break
          }
        }
        this.compactPartialOrder()
      } else {
        for (const perTrack of this.partialByTrack.values()) {
          for (const entry of perTrack.values()) {
            if (now - entry.created > FRAME_TTL_MS) this.deletePartial(entry)
          }
        }
        this.compactPartialOrder()
      }
    }
    if (monotonic) {
      while (this.completedCount > 0 && now - this.completedTime[this.completedHead] > 10000) {
        this.popOldestCompleted()
      }
    } else if (this.completedCount > 0) {
      // Non-monotonic time jump: compact ring in place keeping unexpired entries.
      const keep = this.completedCount
      let writeCount = 0
      for (let i = 0; i < keep; i++) {
        const idx = (this.completedHead + i) & (MAX_COMPLETED - 1)
        const t = this.completedTime[idx]
        const tk = this.completedTKey[idx]
        const sq = this.completedSeq[idx]
        if (now - t > 10000) {
          const set = this.completedByTrack.get(tk)
          set?.delete(sq)
          if (set && set.size === 0) this.completedByTrack.delete(tk)
        } else {
          const dst = (this.completedHead + writeCount) & (MAX_COMPLETED - 1)
          this.completedTKey[dst] = tk
          this.completedSeq[dst] = sq
          this.completedTime[dst] = t
          writeCount++
        }
      }
      this.completedCount = writeCount
    }
  }

  private recordCompleted(tKey: number, uSeq: number, now: number) {
    let set = this.completedByTrack.get(tKey)
    if (set?.has(uSeq)) return
    if (this.completedCount >= MAX_COMPLETED) {
      this.popOldestCompleted()
    }
    if (!set) {
      set = new Set<number>()
      this.completedByTrack.set(tKey, set)
    }
    set.add(uSeq)
    const slot = (this.completedHead + this.completedCount) & (MAX_COMPLETED - 1)
    this.completedTKey[slot] = tKey
    this.completedSeq[slot] = uSeq
    this.completedTime[slot] = now
    this.completedCount++
  }

  missingNacks(now = performance.now()): CallV4Nack[] {
    this.expire(now)
    const out: CallV4Nack[] = []
    for (const perTrack of this.partialByTrack.values()) {
      for (const frame of perTrack.values()) {
        if (frame.trackId === TRACK_AUDIO) continue
        if (frame.attempts >= MAX_NACK_ATTEMPTS) continue
        if (now - frame.created < NACK_DELAY_MS) continue
        if (frame.nackAt !== undefined && now - frame.nackAt < NACK_RETRY_MS) continue
        const missing: number[] = []
        for (let i = 0; i < frame.count && missing.length < 64; i++) {
          if (!frame.chunks[i]) missing.push(i)
        }
        if (!missing.length) continue
        frame.nackAt = now
        frame.attempts++
        out.push({ senderTag: frame.senderTag, trackId: frame.trackId, seq: frame.seq, missing })
        if (out.length >= 4) return out
      }
    }
    return out
  }

  receive(packet: Uint8Array, now = performance.now()): CallV4Frame | null {
    if (now < this.lastExpire || now - this.lastExpire >= EXPIRE_INTERVAL_MS) {
      this.expire(now)
    }
    const header = peekCallV4Header(packet)
    if (!header || !roomTagsEqual(header.roomTag, this.roomTag)) return null

    const tKey = trackKeyNum(header.senderTag, header.trackId)
    const uSeq = header.seq >>> 0
    if (!this.first.has(tKey)) this.first.set(tKey, uSeq)
    const prevHigh = this.highest.get(tKey)
    if (prevHigh === undefined || ((uSeq - prevHigh) >>> 0) < 0x80000000) {
      this.highest.set(tKey, uSeq)
    }

    if (this.isReplayed(tKey, uSeq) || this.hasCompleted(tKey, uSeq)) return null

    const max = header.trackId === TRACK_AUDIO ? MAX_AUDIO_V4_BYTES : MAX_VIDEO_V4_BYTES
    if (header.fragCount === 1) {
      if (packet.length - HEADER_V4 > max) return null
      if (!this.deferReplayCommit) this.acceptVerified(header, now)
      return {
        roomTag: this.roomTag,
        senderTag: header.senderTag,
        trackId: header.trackId,
        flags: header.flags,
        keyEpoch: header.keyEpoch,
        seq: uSeq,
        timestampUs: header.timestampUs,
        payload: packet.slice(HEADER_V4),
      }
    }

    let perTrack = this.partialByTrack.get(tKey)
    let partial = perTrack?.get(uSeq)
    if (!partial) {
      while (this.partialCount >= MAX_PARTIAL) this.evictOldestPartial()
      partial = {
        tKey,
        created: now,
        attempts: 0,
        senderTag: header.senderTag,
        trackId: header.trackId,
        flags: header.flags,
        keyEpoch: header.keyEpoch,
        seq: uSeq,
        timestampUs: header.timestampUs,
        count: header.fragCount,
        received: 0,
        bytes: 0,
        chunks: new Array(header.fragCount),
      }
      if (!perTrack) {
        perTrack = new Map<number, PartialV4>()
        this.partialByTrack.set(tKey, perTrack)
      }
      perTrack.set(uSeq, partial)
      this.partialOrder.push(partial)
      this.partialCount++
    }
    if (
      partial.count !== header.fragCount
      || partial.timestampUs !== header.timestampUs
      || partial.flags !== header.flags
      || partial.keyEpoch !== header.keyEpoch
      || partial.chunks[header.fragIndex]
    ) {
      return null
    }
    const chunk = packet.slice(HEADER_V4)
    partial.bytes += chunk.length
    if (partial.bytes > max) {
      this.deletePartial(partial)
      return null
    }
    partial.chunks[header.fragIndex] = chunk
    if (++partial.received !== partial.count) return null

    const payload = new Uint8Array(partial.bytes)
    let offset = 0
    for (let i = 0; i < partial.count; i++) {
      const part = partial.chunks[i]!
      payload.set(part, offset)
      offset += part.length
    }
    this.deletePartial(partial)
    if (!this.deferReplayCommit) this.acceptVerified(partial, now)
    return {
      roomTag: this.roomTag,
      senderTag: partial.senderTag,
      trackId: partial.trackId,
      flags: partial.flags,
      keyEpoch: partial.keyEpoch,
      seq: partial.seq,
      timestampUs: partial.timestampUs,
      payload,
    }
  }
}
