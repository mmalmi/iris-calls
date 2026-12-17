import {
  aeadOpen,
  aeadSeal,
  ecdh,
  fromHex,
  hkdfDerive,
  signSchnorr,
  toHex,
  verifySchnorr,
  type FipsIdentity,
} from '@fips/core'
import { sha256 } from '@noble/hashes/sha2.js'
import { getPublicKey } from 'nostr-tools/pure'
import { buildCallV4Aad, isValidTrackId, roomTagsEqual, type CallV4Header, type TrackId } from './protocolV4.js'

const encoder = new TextEncoder()
const MEDIA_KEY_INFO = encoder.encode('iris-call-v4-media-key')
const KEY_WRAP_INFO = encoder.encode('iris-call-v4-key-wrap')

function isValidEpoch(epoch: number): boolean {
  return Number.isInteger(epoch) && epoch >= 1 && epoch <= 0xffff
}

function peerXOnlyBytes(peerHex: string): Uint8Array {
  const clean = peerHex.trim().toLowerCase()
  if (/^(02|03)[0-9a-f]{64}$/.test(clean)) return fromHex(clean.slice(2))
  if (/^[0-9a-f]{64}$/.test(clean)) return fromHex(clean)
  throw new Error('Invalid peer public key')
}

function peerCompressedBytes(peerHex: string): Uint8Array {
  const clean = peerHex.trim().toLowerCase()
  if (/^(02|03)[0-9a-f]{64}$/.test(clean)) return fromHex(clean)
  if (/^[0-9a-f]{64}$/.test(clean)) return fromHex(`02${clean}`)
  throw new Error('Invalid peer public key')
}

function mediaCounter(trackId: TrackId, keyEpoch: number, seq: number): bigint {
  return (BigInt(trackId & 0xff) << 56n) | (BigInt(keyEpoch & 0xffff) << 40n) | BigInt(seq >>> 0)
}

export function deriveMediaKey(senderSecret: Uint8Array, roomTag: Uint8Array): Uint8Array {
  return hkdfDerive(senderSecret, roomTag, MEDIA_KEY_INFO, 32)
}

/** Seal an encoded media frame with ChaCha20-Poly1305 binding the full IC04 routing header as AAD. */
export function sealCallV4Frame(mediaKey: Uint8Array, header: CallV4Header, plaintext: Uint8Array): Uint8Array {
  const aad = buildCallV4Aad(header)
  return aeadSeal(mediaKey, mediaCounter(header.trackId, header.keyEpoch, header.seq), plaintext, aad)
}

/** Decrypt and authenticate a sealed IC04 frame. Returns null on tampering, wrong key, or wrong header. */
export function openCallV4Frame(mediaKey: Uint8Array, header: CallV4Header, ciphertext: Uint8Array): Uint8Array | null {
  if (ciphertext.length <= 16) return null
  const aad = buildCallV4Aad(header)
  try {
    return aeadOpen(mediaKey, mediaCounter(header.trackId, header.keyEpoch, header.seq), ciphertext, aad)
  } catch {
    return null
  }
}

function wrapInfo(senderXOnly: Uint8Array, recipientXOnly: Uint8Array): Uint8Array {
  const info = new Uint8Array(KEY_WRAP_INFO.length + 64)
  info.set(KEY_WRAP_INFO, 0)
  info.set(senderXOnly, KEY_WRAP_INFO.length)
  info.set(recipientXOnly, KEY_WRAP_INFO.length + 32)
  return info
}

function wrapAad(roomTag: Uint8Array, epoch: number, senderXOnly: Uint8Array, recipientXOnly: Uint8Array): Uint8Array {
  const aad = new Uint8Array(74)
  aad.set(roomTag, 0)
  aad[8] = (epoch >>> 8) & 0xff
  aad[9] = epoch & 0xff
  aad.set(senderXOnly, 10)
  aad.set(recipientXOnly, 42)
  return aad
}

/** Pairwise directional ECDH wrap of a fresh per-epoch sender secret for one admitted peer (returns hex). */
export function wrapSenderKey(
  localSecretKey: Uint8Array,
  recipientCompressedPeerHex: string,
  roomTag: Uint8Array,
  epoch: number,
  senderSecret: Uint8Array,
): string {
  if (!isValidEpoch(epoch) || senderSecret.length !== 32) {
    throw new Error('Invalid sender key wrap parameters')
  }
  const senderXOnly = fromHex(getPublicKey(localSecretKey))
  const recipientXOnly = peerXOnlyBytes(recipientCompressedPeerHex)
  const shared = ecdh(localSecretKey, peerCompressedBytes(recipientCompressedPeerHex))
  const wrapKey = hkdfDerive(shared, roomTag, wrapInfo(senderXOnly, recipientXOnly), 32)
  const sealed = aeadSeal(wrapKey, BigInt(epoch), senderSecret, wrapAad(roomTag, epoch, senderXOnly, recipientXOnly))
  return toHex(sealed)
}

/** Unwrap a pairwise directional ECDH-wrapped sender secret from an authenticated peer. */
export function unwrapSenderKey(
  localSecretKey: Uint8Array,
  senderCompressedPeerHex: string,
  roomTag: Uint8Array,
  epoch: number,
  wrappedHex: string,
): Uint8Array | null {
  try {
    if (!isValidEpoch(epoch)) return null
    const sealed = fromHex(wrappedHex)
    if (sealed.length !== 48) return null // 32B secret + 16B Poly1305 tag
    const recipientXOnly = fromHex(getPublicKey(localSecretKey))
    const senderXOnly = peerXOnlyBytes(senderCompressedPeerHex)
    const shared = ecdh(localSecretKey, peerCompressedBytes(senderCompressedPeerHex))
    const wrapKey = hkdfDerive(shared, roomTag, wrapInfo(senderXOnly, recipientXOnly), 32)
    return aeadOpen(wrapKey, BigInt(epoch), sealed, wrapAad(roomTag, epoch, senderXOnly, recipientXOnly))
  } catch {
    return null
  }
}

interface RemoteEpochEntry {
  epoch: number
  key: Uint8Array
  installedAt: number
}

/**
 * Manages fresh per-epoch sender media keys completely independent of the meeting URL secret.
 * Keeps at most one prior remote epoch briefly so in-flight packets survive rekey transitions.
 */
export class SenderKeyRing {
  private epoch = 0
  private localSecret?: Uint8Array
  private localKey?: Uint8Array
  private remotes = new Map<number, RemoteEpochEntry[]>()

  constructor(private readonly roomTag: Uint8Array) {}

  get currentEpoch(): number {
    return this.epoch
  }

  localMediaKey(): Uint8Array | undefined {
    return this.localKey
  }

  localSenderSecret(): { epoch: number; secret: Uint8Array } | undefined {
    return this.localSecret ? { epoch: this.epoch, secret: this.localSecret } : undefined
  }

  rotateLocalEpoch(): { epoch: number; secret: Uint8Array } {
    if (this.epoch >= 0xffff) throw new Error('Sender key epoch exhausted')
    this.epoch += 1
    const secret = crypto.getRandomValues(new Uint8Array(32))
    this.localSecret = secret
    this.localKey = deriveMediaKey(secret, this.roomTag)
    return { epoch: this.epoch, secret }
  }

  installRemoteKey(senderTag: number, epoch: number, secret: Uint8Array, now = performance.now()) {
    if (!isValidEpoch(epoch) || secret.length !== 32) return
    const tag = senderTag >>> 0
    const key = deriveMediaKey(secret, this.roomTag)
    const list = this.remotes.get(tag) ?? []
    const existing = list.findIndex(item => item.epoch === epoch)
    if (existing >= 0) {
      list[existing] = { epoch, key, installedAt: now }
    } else {
      list.push({ epoch, key, installedAt: now })
      list.sort((a, b) => b.epoch - a.epoch)
      while (list.length > 2) list.pop()
    }
    this.remotes.set(tag, list)
  }

  remoteMediaKey(senderTag: number, epoch: number, now = performance.now()): Uint8Array | undefined {
    const list = this.remotes.get(senderTag >>> 0)
    if (!list) return undefined
    // Evict superseded previous epoch after 3s grace window.
    while (list.length > 1 && now - list[0].installedAt > 3000) list.pop()
    return list.find(item => item.epoch === epoch)?.key
  }

  removeSender(senderTag: number) {
    this.remotes.delete(senderTag >>> 0)
  }

  clear() {
    this.localSecret?.fill(0)
    this.localKey?.fill(0)
    this.localSecret = undefined
    this.localKey = undefined
    for (const list of this.remotes.values()) {
      for (const item of list) item.key.fill(0)
    }
    this.remotes.clear()
  }
}

export interface OriginCommitEntry {
  trackId: TrackId
  keyEpoch: number
  seq: number
  hashHex: string // 16-byte SHA-256(AAD || ciphertext) prefix
}

export interface OriginCommitMessage {
  senderTag: number
  entries: OriginCommitEntry[]
  sigHex: string // 64-byte BIP-340 Schnorr signature over canonical digest
}

function frameDigest16Hex(header: CallV4Header, ciphertext: Uint8Array): string {
  const aad = buildCallV4Aad(header)
  const buf = new Uint8Array(aad.length + ciphertext.length)
  buf.set(aad, 0)
  buf.set(ciphertext, aad.length)
  return toHex(sha256(buf).subarray(0, 16))
}

function commitDigest(roomTag: Uint8Array, senderTag: number, entries: OriginCommitEntry[]): Uint8Array {
  const parts: Uint8Array[] = [
    encoder.encode('iris-call-v4-origin-commit:'),
    roomTag,
    encoder.encode(`:${senderTag >>> 0}:`),
  ]
  for (const e of entries) {
    parts.push(encoder.encode(`${e.trackId}:${e.keyEpoch}:${e.seq}:${e.hashHex};`))
  }
  const total = parts.reduce((n, p) => n + p.length, 0)
  const joined = new Uint8Array(total)
  let offset = 0
  for (const p of parts) {
    joined.set(p, offset)
    offset += p.length
  }
  return sha256(joined)
}

/**
 * Loss-tolerant periodic BIP-340 Schnorr origin commitment signer.
 * Prevents even a key-holding peer forwarder from impersonating another participant.
 */
export class OriginCommitSigner {
  private pending: OriginCommitEntry[] = []

  constructor(
    private readonly identity: FipsIdentity,
    private readonly roomTag: Uint8Array,
    private readonly senderTag: number,
  ) {}

  record(header: CallV4Header, ciphertext: Uint8Array) {
    this.pending.push({
      trackId: header.trackId,
      keyEpoch: header.keyEpoch,
      seq: header.seq >>> 0,
      hashHex: frameDigest16Hex(header, ciphertext),
    })
    if (this.pending.length > 64) this.pending.shift()
  }

  get pendingCount(): number {
    return this.pending.length
  }

  flush(): OriginCommitMessage | null {
    if (!this.pending.length) return null
    const entries = this.pending.splice(0, this.pending.length)
    const digest = commitDigest(this.roomTag, this.senderTag, entries)
    const sigHex = toHex(signSchnorr(this.identity, digest))
    return { senderTag: this.senderTag, entries, sigHex }
  }
}

export interface OriginVerifyResult {
  ok: boolean
  verified: number
  forged: number
  forgedPeers?: string[]
  invalidSignature?: boolean
}

interface ObservedFrame {
  trackId: TrackId
  keyEpoch: number
  seq: number
  hashHex: string
  ingressPeer?: string
}

/** Verifies received SFrame ciphertexts against sender-signed BIP-340 origin commitments. */
export class OriginCommitVerifier {
  private senderKeys = new Map<number, Uint8Array>()
  // Per-sender bounded maps prevent one malicious sender from evicting another sender's observations.
  private observedBySender = new Map<number, Map<string, ObservedFrame>>()

  constructor(private readonly roomTag: Uint8Array) {}

  registerSender(senderTag: number, xOnlyPubkey: Uint8Array) {
    this.senderKeys.set(senderTag >>> 0, xOnlyPubkey)
  }

  unregisterSender(senderTag: number) {
    const tag = senderTag >>> 0
    this.senderKeys.delete(tag)
    this.observedBySender.delete(tag)
  }

  observeFrame(header: CallV4Header, ciphertext: Uint8Array, ingressPeer?: string) {
    const tag = header.senderTag >>> 0
    let perSender = this.observedBySender.get(tag)
    if (!perSender) {
      perSender = new Map<string, ObservedFrame>()
      this.observedBySender.set(tag, perSender)
    }
    const key = `${header.trackId}:${header.keyEpoch}:${header.seq >>> 0}`
    perSender.set(key, {
      trackId: header.trackId,
      keyEpoch: header.keyEpoch,
      seq: header.seq >>> 0,
      hashHex: frameDigest16Hex(header, ciphertext),
      ingressPeer,
    })
    while (perSender.size > 256) perSender.delete(perSender.keys().next().value!)
  }

  verifyCommit(commit: OriginCommitMessage): OriginVerifyResult {
    if (
      !commit
      || typeof commit !== 'object'
      || typeof commit.senderTag !== 'number'
      || !Number.isInteger(commit.senderTag)
      || typeof commit.sigHex !== 'string'
      || !Array.isArray(commit.entries)
    ) {
      return { ok: false, verified: 0, forged: 0, invalidSignature: true }
    }
    const tag = commit.senderTag >>> 0
    const xOnly = this.senderKeys.get(tag)
    if (!xOnly || !commit.entries.length || commit.entries.length > 64) {
      return { ok: false, verified: 0, forged: 0, invalidSignature: true }
    }
    for (const entry of commit.entries) {
      if (
        !entry
        || typeof entry !== 'object'
        || !Number.isInteger(entry.trackId) || entry.trackId < 1 || entry.trackId > 4
        || !Number.isInteger(entry.keyEpoch) || entry.keyEpoch < 0 || entry.keyEpoch > 0xffff
        || !Number.isInteger(entry.seq) || entry.seq < 0 || entry.seq > 0xffffffff
        || typeof entry.hashHex !== 'string' || !/^[0-9a-f]{32}$/.test(entry.hashHex)
      ) {
        return { ok: false, verified: 0, forged: 0, invalidSignature: true }
      }
    }
    let sig: Uint8Array
    try {
      if (!/^[0-9a-f]{128}$/.test(commit.sigHex)) {
        return { ok: false, verified: 0, forged: 0, invalidSignature: true }
      }
      sig = fromHex(commit.sigHex)
      if (sig.length !== 64) return { ok: false, verified: 0, forged: 0, invalidSignature: true }
    } catch {
      return { ok: false, verified: 0, forged: 0, invalidSignature: true }
    }
    const digest = commitDigest(this.roomTag, commit.senderTag, commit.entries)
    if (!verifySchnorr(sig, digest, xOnly)) {
      return { ok: false, verified: 0, forged: 0, invalidSignature: true }
    }
    const perSender = this.observedBySender.get(tag)
    let verified = 0
    let forged = 0
    const forgedPeers = new Set<string>()
    const spanByTrackEpoch = new Map<string, { min: number; max: number }>()
    for (const entry of commit.entries) {
      const teKey = `${entry.trackId}:${entry.keyEpoch}`
      const seq = entry.seq >>> 0
      const span = spanByTrackEpoch.get(teKey)
      if (!span) {
        spanByTrackEpoch.set(teKey, { min: seq, max: seq })
      } else {
        if (((span.min - seq) >>> 0) < 0x80000000) span.min = seq
        if (((seq - span.max) >>> 0) < 0x80000000) span.max = seq
      }
      if (!perSender) continue
      const key = `${entry.trackId}:${entry.keyEpoch}:${seq}`
      const seen = perSender.get(key)
      if (seen === undefined) continue // Packet dropped in transit; loss-tolerant.
      perSender.delete(key)
      if (seen.hashHex === entry.hashHex) verified++
      else {
        forged++
        if (seen.ingressPeer) forgedPeers.add(seen.ingressPeer)
      }
    }
    // Detect uncommitted forged frames strictly inside this signed batch's [min, max] span.
    // Frames older than span.min may belong to a dropped or reordered earlier commit over
    // unreliable datagrams, so leave recent ones for late-arriving commits and prune very old ones.
    if (perSender) {
      for (const [key, seen] of perSender) {
        const span = spanByTrackEpoch.get(`${seen.trackId}:${seen.keyEpoch}`)
        if (!span) continue
        const afterMin = seen.seq !== span.min && ((seen.seq - span.min) >>> 0) < 0x80000000
        const beforeMax = seen.seq !== span.max && ((span.max - seen.seq) >>> 0) < 0x80000000
        if (afterMin && beforeMax) {
          perSender.delete(key)
          forged++
          if (seen.ingressPeer) forgedPeers.add(seen.ingressPeer)
        } else if (seen.seq !== span.min && ((span.min - seen.seq) >>> 0) > 128 && ((span.min - seen.seq) >>> 0) < 0x80000000) {
          perSender.delete(key)
        }
      }
    }
    return {
      ok: forged === 0,
      verified,
      forged,
      ...(forgedPeers.size ? { forgedPeers: [...forgedPeers] } : {}),
    }
  }
}

/**
 * IC4C: Compact binary wire envelope for BIP-340 Schnorr OriginCommitMessage (~3.7x smaller than JSON).
 *   [0..4]   magic "IC4C"
 *   [4..12]  roomTag (8B)
 *   [12..16] senderTag (u32 BE)
 *   [16..80] sig (64B BIP-340 Schnorr signature)
 *   [80]     count (1..47)
 *   [81..]   count * 23B entries: [1B trackId][2B keyEpoch BE][4B seq BE][16B hash16]
 */
export const ORIGIN_COMMIT_HEADER = 81
export const ORIGIN_COMMIT_ENTRY_BYTES = 23
export const MAX_ORIGIN_COMMIT_BINARY_ENTRIES = 47

export function isOriginCommitPacket(packet: Uint8Array): boolean {
  return (
    packet.length >= ORIGIN_COMMIT_HEADER + ORIGIN_COMMIT_ENTRY_BYTES
    && packet[0] === 73
    && packet[1] === 67
    && packet[2] === 52
    && packet[3] === 67
  )
}

export function encodeOriginCommitBinary(roomTag: Uint8Array, commit: OriginCommitMessage): Uint8Array | null {
  if (
    roomTag.length !== 8
    || !commit
    || !Number.isInteger(commit.senderTag)
    || !Array.isArray(commit.entries)
    || commit.entries.length === 0
    || commit.entries.length > MAX_ORIGIN_COMMIT_BINARY_ENTRIES
    || !/^[0-9a-f]{128}$/.test(commit.sigHex)
  ) {
    return null
  }
  const out = new Uint8Array(ORIGIN_COMMIT_HEADER + commit.entries.length * ORIGIN_COMMIT_ENTRY_BYTES)
  out[0] = 73; out[1] = 67; out[2] = 52; out[3] = 67 // "IC4C"
  out.set(roomTag, 4)
  const tag = commit.senderTag >>> 0
  out[12] = tag >>> 24
  out[13] = (tag >>> 16) & 0xff
  out[14] = (tag >>> 8) & 0xff
  out[15] = tag & 0xff
  out.set(fromHex(commit.sigHex), 16)
  out[80] = commit.entries.length
  let offset = ORIGIN_COMMIT_HEADER
  for (const e of commit.entries) {
    if (
      !isValidTrackId(e.trackId)
      || !Number.isInteger(e.keyEpoch) || e.keyEpoch < 0 || e.keyEpoch > 0xffff
      || !Number.isInteger(e.seq) || e.seq < 0 || e.seq > 0xffffffff
      || !/^[0-9a-f]{32}$/.test(e.hashHex)
    ) {
      return null
    }
    out[offset] = e.trackId
    out[offset + 1] = (e.keyEpoch >>> 8) & 0xff
    out[offset + 2] = e.keyEpoch & 0xff
    const seq = e.seq >>> 0
    out[offset + 3] = seq >>> 24
    out[offset + 4] = (seq >>> 16) & 0xff
    out[offset + 5] = (seq >>> 8) & 0xff
    out[offset + 6] = seq & 0xff
    out.set(fromHex(e.hashHex), offset + 7)
    offset += ORIGIN_COMMIT_ENTRY_BYTES
  }
  return out
}

export function decodeOriginCommitBinary(
  packet: Uint8Array,
  expectedRoomTag?: Uint8Array,
): OriginCommitMessage | null {
  if (!isOriginCommitPacket(packet)) return null
  if (expectedRoomTag && !roomTagsEqual(packet.subarray(4, 12), expectedRoomTag)) return null
  const count = packet[80]
  if (count === 0 || count > MAX_ORIGIN_COMMIT_BINARY_ENTRIES) return null
  if (packet.length !== ORIGIN_COMMIT_HEADER + count * ORIGIN_COMMIT_ENTRY_BYTES) return null
  const senderTag = ((packet[12] << 24) | (packet[13] << 16) | (packet[14] << 8) | packet[15]) >>> 0
  const sigHex = toHex(packet.subarray(16, 80))
  const entries = new Array<OriginCommitEntry>(count)
  let offset = ORIGIN_COMMIT_HEADER
  for (let i = 0; i < count; i++) {
    const trackId = packet[offset]
    if (!isValidTrackId(trackId)) return null
    const keyEpoch = (packet[offset + 1] << 8) | packet[offset + 2]
    const seq = ((packet[offset + 3] << 24) | (packet[offset + 4] << 16) | (packet[offset + 5] << 8) | packet[offset + 6]) >>> 0
    const hashHex = toHex(packet.subarray(offset + 7, offset + 23))
    entries[i] = { trackId, keyEpoch, seq, hashHex }
    offset += ORIGIN_COMMIT_ENTRY_BYTES
  }
  return { senderTag, entries, sigHex }
}
