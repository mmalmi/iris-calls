import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { fromHex, generateIdentity, toHex } from '@fips/core'
import {
  AUDIO_PROFILES,
  ActiveAudioSelector,
  CALL_CODEC,
  CALL_PORT,
  CallAdaptation,
  CallForwarder,
  CallMediaReceiver,
  CallOpus,
  CallTopology,
  CallV4Receiver,
  FLAG_DISCARDABLE,
  FLAG_ENCRYPTED,
  FLAG_KEYFRAME,
  HIGH_BITRATE_TARGET_FANOUT,
  LAYER_PROFILES,
  OriginCommitSigner,
  OriginCommitVerifier,
  ReceiverLayerGuard,
  SenderKeyRing,
  TRACK_AUDIO,
  TRACK_SCREEN,
  TRACK_VIDEO_HIGH,
  TRACK_VIDEO_LOW,
  VoiceCompressor,
  aggregatePublisherDemand,
  buildCallV4Aad,
  callAudioWorklet,
  callEncoding,
  callVideoSize,
  computeAudioRms,
  computeRoomTag,
  computeViewportSubscriptions,
  decodeCallV4Bundle,
  decodeOriginCommitBinary,
  dequantizeEnergyByte,
  encodeCallControl,
  encodeCallMedia,
  encodeCallV4,
  encodeCallV4Bundle,
  encodeOriginCommitBinary,
  isCallV4Bundle,
  isDtxPacket,
  isOriginCommitPacket,
  layerVideoGeometry,
  openCallV4Frame,
  parseCallControl,
  peekCallV4Header,
  quantizeEnergyByte,
  quantizeRttMs,
  routeOptionsForTrack,
  sealCallV4Frame,
  senderTagFromPeer,
  unwrapSenderKey,
  wrapSenderKey,
} from './dist/index.js'

test('IC03 control parsing, fragmentation, reassembly, and NACK missing chunks', () => {
  const callId = '0123456789abcdef0123456789abcdef'
  assert.equal(CALL_PORT, 39511)
  assert.equal(CALL_CODEC, 'opus-h264-v3')
  const ctrl = parseCallControl(encodeCallControl({ v: 3, type: 'offer', call_id: callId, video: true, codec: CALL_CODEC }))
  assert.equal(ctrl?.type, 'offer')
  assert.equal(ctrl?.video, true)

  const payload = new Uint8Array(2500)
  for (let i = 0; i < payload.length; i++) payload[i] = (i * 13) & 0xff
  const packets = encodeCallMedia(callId, { kind: 2, seq: 7, timestamp: 123456, key: true, bytes: payload })
  assert.equal(packets.length, 3)

  const rx = new CallMediaReceiver()
  assert.equal(rx.receive(callId, packets[0], 100), null)
  assert.equal(rx.receive(callId, packets[2], 105), null)
  const nacks = rx.missing(160)
  assert.deepEqual(nacks, [{ frame_seq: 7, missing: [1] }])
  const assembled = rx.receive(callId, packets[1], 170)
  assert.ok(assembled)
  assert.equal(assembled.seq, 7)
  assert.deepEqual(assembled.bytes, payload)
})

test('IC04 conformance vectors match cross-language Rust/TS specification', () => {
  const vectors = JSON.parse(readFileSync(new URL('../test-vectors/vectors.json', import.meta.url), 'utf8'))
  const roomTag = computeRoomTag(vectors.roomId)
  assert.equal(toHex(roomTag), vectors.roomTagHex)
  assert.equal(senderTagFromPeer(vectors.alicePeerHex), vectors.aliceSenderTag)

  const header = {
    roomTag,
    senderTag: vectors.header.senderTag,
    trackId: vectors.header.trackId,
    flags: vectors.header.flags,
    keyEpoch: vectors.header.keyEpoch,
    seq: vectors.header.seq,
    timestampUs: vectors.header.timestampUs,
  }
  assert.equal(toHex(buildCallV4Aad(header)), vectors.aadHex)

  const mediaKey = fromHex(vectors.mediaKeyHex)
  const plaintext = fromHex(vectors.plaintextHex)
  const ciphertext = sealCallV4Frame(mediaKey, header, plaintext)
  assert.equal(toHex(ciphertext), vectors.ciphertextHex)

  const packets = encodeCallV4({ ...header, payload: ciphertext })
  assert.deepEqual(packets.map(toHex), vectors.packetsHex)

  // Verify directional ECDH sender-key wrap/unwrap vectors (Alice -> Bob / Carol).
  const aliceSecret = fromHex(vectors.aliceSecretHex)
  const bobSecret = fromHex(vectors.bobSecretHex)
  const carolSecret = fromHex(vectors.carolSecretHex)
  const senderSecret = fromHex(vectors.senderSecretHex)
  assert.equal(wrapSenderKey(aliceSecret, vectors.bobPeerHex, roomTag, vectors.epoch, senderSecret), vectors.wrappedForBobHex)
  assert.equal(wrapSenderKey(aliceSecret, vectors.carolPeerHex, roomTag, vectors.epoch, senderSecret), vectors.wrappedForCarolHex)
  assert.deepEqual(unwrapSenderKey(bobSecret, vectors.alicePeerHex, roomTag, vectors.epoch, vectors.wrappedForBobHex), senderSecret)
  assert.deepEqual(unwrapSenderKey(carolSecret, vectors.alicePeerHex, roomTag, vectors.epoch, vectors.wrappedForCarolHex), senderSecret)
  // Reflected direction and wrong recipient must fail.
  assert.equal(unwrapSenderKey(aliceSecret, vectors.bobPeerHex, roomTag, vectors.epoch, vectors.wrappedForBobHex), null)
  assert.equal(unwrapSenderKey(carolSecret, vectors.alicePeerHex, roomTag, vectors.epoch, vectors.wrappedForBobHex), null)

  // Verify BIP-340 origin commitment vector.
  const verifier = new OriginCommitVerifier(roomTag)
  verifier.registerSender(vectors.aliceSenderTag, fromHex(vectors.aliceXOnlyHex))
  verifier.observeFrame(header, ciphertext, vectors.alicePeerHex)
  const verified = verifier.verifyCommit(vectors.originCommit)
  assert.equal(verified.ok, true)
  assert.equal(verified.verified, 1)
  assert.equal(verified.forged, 0)

  // Verify HRW topology vectors.
  const topo = new CallTopology(vectors.alicePeerHex)
  for (const peer of vectors.topology.peers) topo.updateCapability(peer)
  assert.deepEqual(topo.eligibleHelpers(), vectors.topology.eligibleHelpers)
  assert.deepEqual(topo.routeForSender(vectors.alicePeerHex, vectors.aliceSenderTag), vectors.topology.routeAlice)

  const rx = new CallV4Receiver(roomTag, true)
  let reassembled = null
  for (const pkt of packets) reassembled = rx.receive(pkt, 1000)
  assert.ok(reassembled)
  const opened = openCallV4Frame(mediaKey, reassembled, reassembled.payload)
  assert.ok(opened)
  assert.equal(toHex(opened), vectors.plaintextHex)
  assert.equal(rx.acceptVerified(reassembled, 1000), true)
  // Replay must be rejected after verified commit.
  assert.equal(rx.acceptVerified(reassembled, 1001), false)

  // Verify v4.1 cross-language parity vectors: IC4B, IC4C, RTT/energy quantization, 64-peer sharding.
  const v41 = vectors.v41
  const bundleIn = v41.ic4bInputPacketsHex.map(fromHex)
  const bundles = encodeCallV4Bundle(roomTag, bundleIn, 1180)
  assert.equal(bundles.length, 1)
  assert.equal(isCallV4Bundle(bundles[0]), true)
  assert.equal(toHex(bundles[0]), v41.ic4bBundleHex)
  const unpacked = decodeCallV4Bundle(bundles[0], roomTag)
  assert.ok(unpacked)
  assert.deepEqual(unpacked.map(toHex), v41.ic4bInputPacketsHex)

  const ic4c = encodeOriginCommitBinary(roomTag, vectors.originCommit)
  assert.ok(ic4c && isOriginCommitPacket(ic4c))
  assert.equal(toHex(ic4c), v41.ic4cCommitHex)
  assert.deepEqual(decodeOriginCommitBinary(ic4c, roomTag), vectors.originCommit)

  for (const [rtt, expected] of v41.quantizeRttCases) {
    assert.equal(quantizeRttMs(rtt), expected)
  }
  for (const [rms, expected] of v41.quantizeEnergyCases) {
    assert.equal(quantizeEnergyByte(rms), expected)
  }

  const topo64 = new CallTopology(v41.sharding64.localPeer)
  for (const cap of v41.sharding64.caps) topo64.updateCapability(cap)
  assert.deepEqual(topo64.eligibleHelpers(0), v41.sharding64.eligibleHelpers)
  assert.equal(topo64.recommendedHelperPoolSize(), v41.sharding64.recommendedPoolSize)
  assert.deepEqual(topo64.topologyHealth(0), v41.sharding64.health)
  for (const check of v41.sharding64.senderChecks) {
    assert.deepEqual(topo64.senderUploadHelpers(check.senderPeer, check.senderTag, 0), check.uploadHelpers)
  }
  for (const check of v41.sharding64.listenerChecks) {
    assert.deepEqual(topo64.listenerHelperForSender(check.senderPeer, check.senderTag, check.listenerPeer, 0), check.route)
  }
})

test('IC04 directional ECDH sender key wrap rejects reflected direction and verifies origin commits', async () => {
  const alice = await generateIdentity()
  const bob = await generateIdentity()
  const alicePeer = toHex(alice.publicKey)
  const bobPeer = toHex(bob.publicKey)
  const roomTag = computeRoomTag('iris-calls-pkg-room')

  const ring = new SenderKeyRing(roomTag)
  const { epoch, secret } = ring.rotateLocalEpoch()
  const wrapped = wrapSenderKey(alice.secretKey, bobPeer, roomTag, epoch, secret)

  // Intended recipient unwraps successfully.
  const unwrapped = unwrapSenderKey(bob.secretKey, alicePeer, roomTag, epoch, wrapped)
  assert.ok(unwrapped)
  assert.deepEqual(unwrapped, secret)

  // Directional binding: Alice cannot unwrap her own ciphertext as if sent by Bob.
  assert.equal(unwrapSenderKey(alice.secretKey, bobPeer, roomTag, epoch, wrapped), null)

  // Origin commitments verify genuine SFrame ciphertext and detect forgery.
  const tag = senderTagFromPeer(alicePeer)
  const signer = new OriginCommitSigner(alice, roomTag, tag)
  const verifier = new OriginCommitVerifier(roomTag)
  verifier.registerSender(tag, alice.publicKey.slice(1))

  const header = { roomTag, senderTag: tag, trackId: TRACK_VIDEO_HIGH, flags: FLAG_KEYFRAME | FLAG_ENCRYPTED, keyEpoch: epoch, seq: 1, timestampUs: 33333 }
  const ct = sealCallV4Frame(ring.localMediaKey(), header, new Uint8Array([0, 0, 0, 1, 0x65, 9]))
  signer.record(header, ct)
  verifier.observeFrame(header, ct, alicePeer)
  const commit = signer.flush()
  assert.ok(commit)
  const verified = verifier.verifyCommit(commit)
  assert.equal(verified.ok, true)
  assert.equal(verified.verified, 1)
  assert.equal(verified.forged, 0)

  // Reordered or dropped earlier origin commits must not cause false forgery alerts.
  const h2 = { ...header, seq: 2, timestampUs: 66666 }
  const h3 = { ...header, seq: 3, timestampUs: 99999 }
  const ct2 = sealCallV4Frame(ring.localMediaKey(), h2, new Uint8Array([0, 0, 0, 1, 0x41, 2]))
  const ct3 = sealCallV4Frame(ring.localMediaKey(), h3, new Uint8Array([0, 0, 0, 1, 0x41, 3]))
  signer.record(h2, ct2)
  const commit2 = signer.flush()
  signer.record(h3, ct3)
  const commit3 = signer.flush()
  verifier.observeFrame(h2, ct2, alicePeer)
  verifier.observeFrame(h3, ct3, alicePeer)
  // Deliver commit3 before commit2 (out-of-order unreliable datagrams).
  const v3 = verifier.verifyCommit(commit3)
  assert.deepEqual(v3, { ok: true, verified: 1, forged: 0 })
  const v2 = verifier.verifyCommit(commit2)
  assert.deepEqual(v2, { ok: true, verified: 1, forged: 0 })

  // Uncommitted frame injected strictly inside a signed batch span is flagged with exact ingress peer.
  const h10 = { ...header, seq: 10, timestampUs: 100000 }
  const h11Fake = { ...header, seq: 11, timestampUs: 110000 }
  const h12 = { ...header, seq: 12, timestampUs: 120000 }
  const ct10 = sealCallV4Frame(ring.localMediaKey(), h10, new Uint8Array([0, 0, 0, 1, 0x41, 10]))
  const ct11Fake = sealCallV4Frame(ring.localMediaKey(), h11Fake, new Uint8Array([0, 0, 0, 1, 0x41, 99]))
  const ct12 = sealCallV4Frame(ring.localMediaKey(), h12, new Uint8Array([0, 0, 0, 1, 0x41, 12]))
  signer.record(h10, ct10)
  signer.record(h12, ct12)
  verifier.observeFrame(h10, ct10, alicePeer)
  verifier.observeFrame(h11Fake, ct11Fake, bobPeer)
  verifier.observeFrame(h12, ct12, alicePeer)
  const forgedRes = verifier.verifyCommit(signer.flush())
  assert.equal(forgedRes.ok, false)
  assert.equal(forgedRes.verified, 2)
  assert.equal(forgedRes.forged, 1)
  assert.deepEqual(forgedRes.forgedPeers, [bobPeer])
})

test('IC04 blind forwarder, HRW topology, viewport subscriptions, adaptation, and quality', async () => {
  const roomTag = computeRoomTag('forwarder-room')
  const senderPeer = '02' + 'aa'.repeat(32)
  const subPeer = '02' + 'bb'.repeat(32)
  const senderTag = senderTagFromPeer(senderPeer)
  const forwarded = []
  const fwd = new CallForwarder({
    roomTag,
    sendDatagram: async (peer, pkt) => {
      forwarded.push({ peer, len: pkt.length })
    },
  })
  fwd.setSubscriptions(subPeer, [{ senderTag, tracks: [TRACK_AUDIO, TRACK_VIDEO_LOW] }])
  const pkts = encodeCallV4({
    roomTag,
    senderTag,
    trackId: TRACK_VIDEO_LOW,
    flags: FLAG_ENCRYPTED | FLAG_KEYFRAME,
    keyEpoch: 1,
    seq: 42,
    timestampUs: 1000,
    payload: new Uint8Array(64),
  })
  assert.equal(peekCallV4Header(pkts[0])?.seq, 42)
  assert.equal(await fwd.ingestDatagram(senderPeer, pkts[0], 1000), 1)
  assert.equal(forwarded.length, 1)
  assert.equal(forwarded[0].peer, subPeer)

  const subs = computeViewportSubscriptions({
    peers: [
      { peer: senderPeer, videoEnabled: true, screenSharing: false },
      { peer: subPeer, videoEnabled: true, screenSharing: false },
    ],
    focusedPeer: senderPeer,
    maxVideoDecoders: 4,
  })
  const demand = aggregatePublisherDemand(subs)
  assert.equal(demand.wantHigh, true)

  const adapt = new CallAdaptation(2_000_000, 0, 150_000)
  adapt.sentFrame(10)
  adapt.feedback({ feedback_seq: 1, video_seq: 10, received_frames: 1, received_bytes: 5000, interval_ms: 1000 }, 1000)
  assert.ok(adapt.target > 1_200_000)
  assert.equal(callEncoding({ quality: 'auto' }).maxBitrate, 2_000_000)
  assert.ok(callVideoSize({ quality: 'auto' }, { width: 1280, height: 720 }, 1_500_000).width <= 1280)
  assert.equal(LAYER_PROFILES.low.maxWidth, 480)
  assert.equal(layerVideoGeometry('high', { width: 1280, height: 720 }, 1_200_000).width, 1280)
  assert.ok(callAudioWorklet.includes("registerProcessor('iris-call-audio'") && callAudioWorklet.includes('event.data.stop'))
  // Exercise worklet timing across non-128 quantum sizes.
  let Proc
  globalThis.currentTime = 0
  globalThis.sampleRate = 48000
  new Function('AudioWorkletProcessor', 'registerProcessor', callAudioWorklet)(
    class {
      port = { onmessage: null, postMessage: m => this._msgs.push(m) }
      _msgs = []
    },
    (_name, cls) => { Proc = cls },
  )
  const proc = new Proc()
  proc.port.onmessage({ data: { active: true } })
  for (const len of [128, 2048, 704]) {
    const out = new Float32Array(len)
    proc.process([[new Float32Array(len)]], [[out]])
    globalThis.currentTime += len / 48000
    proc.port.onmessage({ data: { played: true, captured: true } })
  }
  const playouts = proc._msgs.filter(m => m.playout !== undefined)
  assert.equal(playouts.length, 3)
  assert.ok(Math.abs(playouts[0].playout - 0.02) < 1e-6)
  delete globalThis.currentTime
  delete globalThis.sampleRate
})

test('CallOpus encodes, decodes, and detects DTX stubs using pinned libopus WASM', async () => {
  const opus = await CallOpus.open()
  try {
    const pcm = new Float32Array(960)
    for (let i = 0; i < 960; i++) pcm[i] = Math.sin((i * 2 * Math.PI * 440) / 48000) * 0.25
    const encoded = opus.encode(pcm)
    assert.ok(encoded.length > 2 && encoded.length <= 1275)
    assert.equal(isDtxPacket(encoded), false)
    assert.equal(isDtxPacket(new Uint8Array([0xf8])), true)
    const decoded = opus.decode(encoded)
    assert.ok(decoded && decoded.length === 960)
  } finally {
    opus.close()
  }
})

test('IC4B cross-speaker bundling and IC4C compact binary origin commits round-trip and reject corruption', async () => {
  const alice = await generateIdentity()
  const roomTag = computeRoomTag('bundle-commit-room')
  const tagA = senderTagFromPeer(toHex(alice.publicKey))
  const ring = new SenderKeyRing(roomTag)
  const { epoch } = ring.rotateLocalEpoch()
  const key = ring.localMediaKey()
  const signer = new OriginCommitSigner(alice, roomTag, tagA)
  const verifier = new OriginCommitVerifier(roomTag)
  verifier.registerSender(tagA, alice.publicKey.slice(1))

  const frames = []
  for (let seq = 1; seq <= 10; seq++) {
    const hdr = {
      roomTag,
      senderTag: tagA,
      trackId: TRACK_AUDIO,
      flags: FLAG_ENCRYPTED,
      keyEpoch: epoch,
      seq,
      timestampUs: seq * 20_000,
    }
    const ct = sealCallV4Frame(key, hdr, new Uint8Array(60).fill(seq))
    signer.record(hdr, ct)
    verifier.observeFrame(hdr, ct, toHex(alice.publicKey))
    frames.push(encodeCallV4({ ...hdr, payload: ct })[0])
  }

  // Pack all 10 opaque encrypted IC04 frames into a single IC4B datagram (<= 1180B MTU).
  const bundles = encodeCallV4Bundle(roomTag, frames)
  assert.equal(bundles.length, 1)
  assert.equal(isCallV4Bundle(bundles[0]), true)
  const unpacked = decodeCallV4Bundle(bundles[0], roomTag)
  assert.ok(unpacked && unpacked.length === 10)
  for (let i = 0; i < 10; i++) {
    assert.deepEqual(unpacked[i], frames[i])
  }
  // Wrong room tag or truncated trailing bytes must fail cleanly.
  assert.equal(decodeCallV4Bundle(bundles[0], computeRoomTag('other-room')), null)
  assert.equal(decodeCallV4Bundle(bundles[0].subarray(0, bundles[0].length - 1), roomTag), null)

  // Compact binary IC4C origin commit is >3x smaller than JSON and verifies identically.
  const commit = signer.flush()
  assert.ok(commit)
  const jsonBytes = new TextEncoder().encode(JSON.stringify(commit)).length
  const binCommit = encodeOriginCommitBinary(roomTag, commit)
  assert.ok(binCommit)
  assert.equal(isOriginCommitPacket(binCommit), true)
  assert.ok(binCommit.length * 3 < jsonBytes, `expected >3x compression (${binCommit.length} vs ${jsonBytes})`)
  const decoded = decodeOriginCommitBinary(binCommit, roomTag)
  assert.deepEqual(decoded, commit)
  const res = verifier.verifyCommit(decoded)
  assert.equal(res.ok, true)
  assert.equal(res.verified, 10)
  assert.equal(res.forged, 0)
  assert.equal(decodeOriginCommitBinary(binCommit, computeRoomTag('other-room')), null)
})

test('CallTopology handles 64-peer listener sharding, 1..n silent helper drops, overload spill, and 0-helper degraded mode', () => {
  const peers = Array.from({ length: 64 }, (_, i) => `02${(i + 1).toString(16).padStart(8, '0').padEnd(64, '0')}`)
  const tags = peers.map(p => senderTagFromPeer(p))
  const topo = new CallTopology(peers[63])

  // 12 desktop helpers (peers 0..11) + 52 mobile/leaf peers (peers 12..63).
  for (let i = 0; i < 64; i++) {
    topo.updateCapability({
      peer: peers[i],
      direct: true,
      rttMs: quantizeRttMs(18 + (i % 20)),
      uplinkKbps: i < 12 ? 30_000 : 4_000,
      mobile: i >= 12,
      background: false,
      maxFanout: i < 12 ? 20 : 0,
    })
  }
  assert.equal(quantizeRttMs(25), 20)
  assert.equal(quantizeRttMs(80), 70)
  assert.equal(quantizeRttMs(180), 150)
  assert.equal(quantizeRttMs(400), 300)

  const health = topo.topologyHealth(1000)
  assert.equal(health.mode, 'assisted')
  assert.equal(health.eligibleHelpers, 12)
  assert.equal(health.recommendedAudioCap, 4)

  // Sender 20 uploads to 4 helpers; 63 listeners spread evenly (~15 each) across those 4 helpers,
  // and each listener's standby is ALSO one of sender 20's upload helpers (0.5-RTT failover!).
  const uploadHelpers = topo.senderUploadHelpers(peers[20], tags[20], 1000)
  assert.equal(uploadHelpers.length, 4)
  const helperCounts = new Map(uploadHelpers.map(h => [h, 0]))
  for (let l = 0; l < 64; l++) {
    if (l === 20) continue
    const route = topo.listenerHelperForSender(peers[20], tags[20], peers[l], 1000)
    if (uploadHelpers.includes(peers[l])) {
      assert.equal(route.mode, 'mesh')
    } else {
      assert.equal(route.mode, 'assisted')
      assert.ok(route.primary && uploadHelpers.includes(route.primary))
      assert.ok(route.standby && uploadHelpers.includes(route.standby) && route.standby !== route.primary)
      helperCounts.set(route.primary, (helperCounts.get(route.primary) ?? 0) + 1)
    }
  }
  const maxListeners = Math.max(...helperCounts.values())
  assert.ok(maxListeners <= 26, `expected listener sharding across 4 helpers, got max=${maxListeners}`)

  // 1 silent helper drop via WebRTC disconnect immediately removes it from eligibility (ignoring stale direct=true).
  const dropped1 = uploadHelpers[0]
  assert.equal(topo.markDirectDisconnected(dropped1, 2000), true)
  assert.equal(topo.isHelperUnhealthy(dropped1, 2000), true)
  const afterDrop1 = topo.senderUploadHelpers(peers[20], tags[20], 2000)
  assert.equal(afterDrop1.length, 4)
  assert.equal(afterDrop1.includes(dropped1), false)

  // n silent helper drops via stale liveness expiry (4.5s) fail over cleanly without touching active helpers.
  for (const h of afterDrop1) topo.recordPeerActivity(h, 2000)
  // Keep only the last helper alive at t=6000; first 3 go silent past 4.5s -> expired at t=7000.
  topo.recordPeerActivity(afterDrop1[3], 6000)
  const expired = topo.expireStaleHelpers(afterDrop1, 4500, 7000)
  assert.deepEqual(expired.sort(), afterDrop1.slice(0, 3).sort())
  const afterDropN = topo.senderUploadHelpers(peers[20], tags[20], 7000)
  assert.equal(afterDropN.length, 4)
  for (const dead of expired) assert.equal(afterDropN.includes(dead), false)

  // Overloaded helper is deprioritized behind healthy helpers.
  const overloadedPeer = afterDropN[0]
  topo.updateCapability({
    peer: overloadedPeer,
    direct: true,
    rttMs: 20,
    uplinkKbps: 30_000,
    mobile: false,
    background: false,
    maxFanout: 20,
    overloaded: true,
  })
  const rankedHelpers = topo.eligibleHelpers(7000)
  assert.equal(rankedHelpers[rankedHelpers.length - 1], overloadedPeer)

  // Dropping ALL remaining helpers switches topologyHealth to 'degraded' (recommendedAudioCap = 2), preventing 63x mesh blowup.
  for (const h of topo.eligibleHelpers(7000)) topo.markHelperUnhealthy(h, 7000)
  const degraded = topo.topologyHealth(7000)
  assert.equal(degraded.mode, 'degraded')
  assert.equal(degraded.eligibleHelpers, 0)
  assert.equal(degraded.recommendedAudioCap, 2)
})

test('CallForwarder enforces per-listener audio cap, concurrent speaker cap, audio AQM, overload signal, and IC4B tick bundling', async () => {
  const roomTag = computeRoomTag('fwd-64p-room')
  const senders = Array.from({ length: 10 }, (_, i) => `02${(i + 10).toString(16).padStart(8, '0').padEnd(64, '0')}`)
  const tags = senders.map(p => senderTagFromPeer(p))
  const subA = '02' + 'aa'.repeat(32)
  const subB = '02' + 'bb'.repeat(32)

  const delivered = []
  const overloadEvents = []
  const fwd = new CallForwarder({
    roomTag,
    sendDatagram: async (dst, payload) => {
      delivered.push({ dst, payload: payload.slice() })
    },
    maxAudioSubscriptionsPerPeer: 4,
    maxConcurrentAudioSpeakers: 4,
    audioBundleWindowMs: 20,
    bundleAllSubscribers: true,
    maxOutBytesPerSec: 1200,
    overloadRecoveryMs: 1000,
    onOverloadChange: flag => overloadEvents.push(flag),
  })

  try {
    // Even if subA tries to subscribe to all 10 speakers, forwarder enforces maxAudioSubscriptionsPerPeer = 4.
    fwd.setSubscriptions(subA, tags.map(senderTag => ({ senderTag, tracks: [TRACK_AUDIO] })))
    fwd.setSubscriptions(subB, tags.slice(0, 4).map(senderTag => ({ senderTag, tracks: [TRACK_AUDIO] })))
    assert.equal(fwd.upstreamTracks(tags[0]).length, 1)
    assert.equal(fwd.upstreamTracks(tags[3]).length, 1)
    assert.equal(fwd.upstreamTracks(tags[4]).length, 0)
    // Add subC subscribed to sender 4 so sender 4 has a route and hits maxConcurrentAudioSpeakers = 4.
    const subC = '02' + 'cc'.repeat(32)
    fwd.setSubscriptions(subC, [{ senderTag: tags[4], tracks: [TRACK_AUDIO] }])
    assert.equal(fwd.upstreamTracks(tags[4]).length, 1)

    // Ingest 4 simultaneous speakers in the same 20ms tick -> bundled into 1 IC4B datagram per subscriber!
    for (let s = 0; s < 4; s++) {
      const pkt = encodeCallV4({
        roomTag,
        senderTag: tags[s],
        trackId: TRACK_AUDIO,
        flags: FLAG_ENCRYPTED,
        keyEpoch: 1,
        seq: 1,
        timestampUs: 20_000,
        payload: new Uint8Array(64).fill(s + 1),
      })[0]
      await fwd.ingestDatagram(senders[s], pkt, 1000)
    }
    // 5th concurrent speaker within TTL is shed by maxConcurrentAudioSpeakers = 4.
    const pkt5 = encodeCallV4({
      roomTag,
      senderTag: tags[4],
      trackId: TRACK_AUDIO,
      flags: FLAG_ENCRYPTED,
      keyEpoch: 1,
      seq: 1,
      timestampUs: 20_000,
      payload: new Uint8Array(64).fill(5),
    })[0]
    assert.equal(await fwd.ingestDatagram(senders[4], pkt5, 1010), 0)
    assert.equal(fwd.stats().droppedAudioSpeakerCap, 1)

    const flushed = await fwd.flushAudioBundles(undefined, 1020)
    assert.equal(flushed, 2) // 1 bundled datagram to subA + 1 to subB (instead of 8!)
    assert.equal(delivered.length, 2)
    assert.equal(isCallV4Bundle(delivered[0].payload), true)
    assert.equal(decodeCallV4Bundle(delivered[0].payload, roomTag)?.length, 4)
    assert.equal(fwd.stats().audioBundlesSent, 2)
    assert.equal(fwd.stats().audioFramesBundled, 8)

    // Single-speaker tick sends raw IC04 directly (0 bytes bundle overhead).
    delivered.length = 0
    const singlePkt = encodeCallV4({
      roomTag,
      senderTag: tags[0],
      trackId: TRACK_AUDIO,
      flags: FLAG_ENCRYPTED,
      keyEpoch: 1,
      seq: 2,
      timestampUs: 40_000,
      payload: new Uint8Array(64).fill(9),
    })[0]
    await fwd.ingestDatagram(senders[0], singlePkt, 1040)
    await fwd.flushAudioBundles(undefined, 1060)
    assert.equal(delivered.length, 2)
    assert.equal(isCallV4Bundle(delivered[0].payload), false)
    assert.deepEqual(delivered[0].payload, singlePkt)

    // Push past maxOutBytesPerSec to trigger overload hysteresis, then verify recovery.
    for (let seq = 3; seq <= 8; seq++) {
      const p = encodeCallV4({
        roomTag,
        senderTag: tags[0],
        trackId: TRACK_AUDIO,
        flags: FLAG_ENCRYPTED,
        keyEpoch: 1,
        seq,
        timestampUs: seq * 20_000,
        payload: new Uint8Array(120).fill(seq),
      })[0]
      await fwd.ingestDatagram(senders[0], p, 1100)
      await fwd.flushAudioBundles(undefined, 1100)
    }
    assert.equal(fwd.isOverloaded(1100), true)
    assert.equal(overloadEvents[0], true)
    // After overloadRecoveryMs + quiet rolling window, overload clears.
    assert.equal(fwd.isOverloaded(2500), false)
    assert.equal(overloadEvents[overloadEvents.length - 1], false)
  } finally {
    fwd.clear()
  }

  // Verify bounded per-subscriber audio queue drops oldest under real backpressure instead of leaking.
  let releaseSend
  let sendCount = 0
  const stalledFwd = new CallForwarder({
    roomTag,
    maxAudioQueuePacketsPerSubscriber: 2,
    sendDatagram: async () => {
      sendCount++
      if (sendCount === 1) await new Promise(r => { releaseSend = r })
    },
  })
  stalledFwd.setSubscriptions(subA, [{ senderTag: tags[0], tracks: [TRACK_AUDIO] }])
  const p1 = encodeCallV4({ roomTag, senderTag: tags[0], trackId: TRACK_AUDIO, flags: FLAG_ENCRYPTED, keyEpoch: 1, seq: 1, timestampUs: 1000, payload: new Uint8Array(32) })[0]
  const p2 = encodeCallV4({ roomTag, senderTag: tags[0], trackId: TRACK_AUDIO, flags: FLAG_ENCRYPTED, keyEpoch: 1, seq: 2, timestampUs: 2000, payload: new Uint8Array(32) })[0]
  const p3 = encodeCallV4({ roomTag, senderTag: tags[0], trackId: TRACK_AUDIO, flags: FLAG_ENCRYPTED, keyEpoch: 1, seq: 3, timestampUs: 3000, payload: new Uint8Array(32) })[0]
  const p4 = encodeCallV4({ roomTag, senderTag: tags[0], trackId: TRACK_AUDIO, flags: FLAG_ENCRYPTED, keyEpoch: 1, seq: 4, timestampUs: 4000, payload: new Uint8Array(32) })[0]
  const j1 = stalledFwd.ingestDatagram(senders[0], p1, 1000)
  await stalledFwd.ingestDatagram(senders[0], p2, 1020)
  await stalledFwd.ingestDatagram(senders[0], p3, 1040)
  await stalledFwd.ingestDatagram(senders[0], p4, 1060)
  assert.ok(stalledFwd.stats().droppedAudioBackpressure >= 1)
  releaseSend()
  await j1
  stalledFwd.clear()
})

test('ActiveAudioSelector enforces receiver-driven top-4 with sticky hysteresis and zero cleartext VAD', () => {
  const selector = new ActiveAudioSelector({ maxSpeakers: 4, holdMs: 1500, switchMargin: 1.25 })
  const pcmLoud = new Float32Array(960).fill(0.4)
  const rms = computeAudioRms(pcmLoud)
  assert.ok(Math.abs(rms - 0.4) < 1e-6)
  const q = quantizeEnergyByte(rms)
  assert.ok(q > 200 && Math.abs(dequantizeEnergyByte(q) - rms) < 0.05)

  // 10 concurrent speakers with distinct loudness levels -> selects top 4.
  for (let i = 0; i < 10; i++) {
    selector.reportActivity(`p${i}`, 0.05 + i * 0.04, 0, 1000)
  }
  const top4 = selector.select(1000)
  assert.deepEqual([...top4].sort(), ['p6', 'p7', 'p8', 'p9'])

  // A marginally louder challenger (10% louder < 25% switchMargin) does NOT thrash held top-4 within holdMs.
  selector.reportActivity('p0', 0.31, 0, 1500) // p6 is 0.29 * 1.25 = 0.3625 held
  assert.equal(selector.select(1500).has('p6'), true)
  assert.equal(selector.select(1500).has('p0'), false)

  // A significantly louder or higher-priority peer DOES enter top-4.
  selector.reportActivity('p0', 0.5, 1, 1600)
  assert.equal(selector.select(1600).has('p0'), true)

  // computeViewportSubscriptions honors audioEnabled=false (deafen) and activeAudioPeers top-K set.
  const peers = ['p0', 'p6', 'p7', 'p8', 'p9', 'p1'].map(peer => ({ peer, videoEnabled: false, screenSharing: false }))
  const topSubs = computeViewportSubscriptions({ peers, focusedPeer: null, activeAudioPeers: new Set(['p0', 'p7', 'p8', 'p9']) })
  assert.equal(topSubs.get('p0')?.audio, true)
  assert.equal(topSubs.get('p1')?.audio, false)
  const deafSubs = computeViewportSubscriptions({ peers, focusedPeer: null, audioEnabled: false })
  for (const sub of deafSubs.values()) assert.equal(sub.audio, false)

  assert.equal(AUDIO_PROFILES.interactive.frameMs, 20)
  assert.equal(AUDIO_PROFILES.largeRoom.frameMs, 40)
  assert.equal(AUDIO_PROFILES.largeRoom.samplesPerFrame, 1920)
  assert.equal(AUDIO_PROFILES.largeRoom.bitrate, 16_000)
})

test('CallV4Receiver 256-bit replay bitmap handles out-of-order, boundary 255/256, large jumps, and u32 wraparound', () => {
  const roomTag = computeRoomTag('replay-bitmap-room')
  const rx = new CallV4Receiver(roomTag, true)
  const senderTag = 0x12345678
  const mk = seq => encodeCallV4({
    roomTag,
    senderTag,
    trackId: TRACK_AUDIO,
    flags: FLAG_ENCRYPTED,
    keyEpoch: 1,
    seq: seq >>> 0,
    timestampUs: 1000,
    payload: new Uint8Array(24).fill(7),
  })[0]

  // Accept seq=300, then out-of-order seq=45 (behind=255 -> accepted), seq=44 (behind=256 -> rejected), duplicate 45 -> rejected.
  const f300 = rx.receive(mk(300), 1000)
  assert.ok(f300 && rx.acceptVerified(f300, 1000))
  const f45 = rx.receive(mk(45), 1001)
  assert.ok(f45 && rx.acceptVerified(f45, 1001))
  assert.equal(rx.receive(mk(45), 1002), null)
  assert.equal(rx.receive(mk(44), 1003), null)

  // Large jump >= 256 clears old bitmap cleanly.
  const f900 = rx.receive(mk(900), 1010)
  assert.ok(f900 && rx.acceptVerified(f900, 1010))
  assert.equal(rx.receive(mk(644), 1011), null) // behind = 256
  const f645 = rx.receive(mk(645), 1012) // behind = 255
  assert.ok(f645 && rx.acceptVerified(f645, 1012))

  // Wraparound across u32::MAX -> 0
  const rxWrap = new CallV4Receiver(roomTag, true)
  const fMax = rxWrap.receive(mk(0xfffffffe), 1000)
  assert.ok(fMax && rxWrap.acceptVerified(fMax, 1000))
  const fZero = rxWrap.receive(mk(1), 1001)
  assert.ok(fZero && rxWrap.acceptVerified(fZero, 1001))
  const fFf = rxWrap.receive(mk(0xffffffff), 1002)
  assert.ok(fFf && rxWrap.acceptVerified(fFf, 1002))
  assert.equal(rxWrap.receive(mk(0xfffffffe), 1003), null)
  assert.equal(rxWrap.receive(mk(0xffffffff), 1004), null)
})

test('CallOpus PLC concealment & DTX suppression, CallAdaptation backoff/recovery, ReceiverLayerGuard, forwarder NACK/AQM, and epoch lockout', async () => {
  // 1. Opus PLC + DTX suppression + speech resumption
  const opus = await CallOpus.open()
  try {
    const tone = new Float32Array(960)
    for (let i = 0; i < 960; i++) tone[i] = Math.sin((i * 2 * Math.PI * 440) / 48000) * 0.3
    const speechPkt = opus.encode(tone)
    assert.equal(isDtxPacket(speechPkt), false)
    assert.equal(opus.decode(speechPkt)?.length, 960)
    // PLC concealment for lost frame
    const concealed = opus.decode(null)
    assert.ok(concealed && concealed.length === 960)
    // Sustained silence triggers Opus DTX
    const silence = new Float32Array(960)
    let sawDtx = false
    for (let i = 0; i < 40; i++) {
      if (isDtxPacket(opus.encode(silence))) { sawDtx = true; break }
    }
    assert.equal(sawDtx, true)
    assert.equal(isDtxPacket(opus.encode(tone)), false)
  } finally {
    opus.close()
  }

  // 2. CallAdaptation step-down under packet loss + recovery + wraparound
  const adapt = new CallAdaptation(2_000_000, 0, 150_000)
  for (let seq = 1; seq <= 30; seq++) adapt.sentFrame(seq)
  adapt.feedback({ feedback_seq: 1, video_seq: 30, received_frames: 15, received_bytes: 50_000, interval_ms: 1000 }, 1000)
  assert.ok(adapt.target < 1_000_000)
  const lowered = adapt.target
  for (let round = 2; round <= 6; round++) {
    const endSeq = 30 + (round - 1) * 30
    for (let s = endSeq - 29; s <= endSeq; s++) adapt.sentFrame(s)
    adapt.feedback({ feedback_seq: round, video_seq: endSeq, received_frames: 30, received_bytes: 250_000, interval_ms: 1000 }, round * 1000)
  }
  assert.ok(adapt.target > lowered)

  // 3. ReceiverLayerGuard isolates a single congested viewer without degrading others
  const guard = new ReceiverLayerGuard({ downgradeLossRatio: 0.12, recoverHealthyMs: 3000 })
  assert.equal(guard.report('peer-a', 'high', { expected: 30, received: 20, intervalMs: 1000 }), 'low')
  assert.equal(guard.isDegraded('peer-a'), true)
  assert.equal(guard.report('peer-a', 'low', { expected: 15, received: 15, intervalMs: 2000 }), 'low')
  assert.equal(guard.report('peer-a', 'low', { expected: 15, received: 15, intervalMs: 1000 }), 'high')
  assert.equal(guard.isDegraded('peer-a'), false)

  // 4. CallV4Receiver NACK tracking & partial expiry + CallForwarder NACK cache, keyframe coalescing, and discardable AQM
  const roomTag = computeRoomTag('nack-aqm-rekey-room')
  const senderPeer = '02' + '11'.repeat(32)
  const subPeer = '02' + '22'.repeat(32)
  const senderTag = senderTagFromPeer(senderPeer)
  const bigFrame = encodeCallV4({
    roomTag,
    senderTag,
    trackId: TRACK_VIDEO_HIGH,
    flags: FLAG_ENCRYPTED | FLAG_KEYFRAME,
    keyEpoch: 1,
    seq: 7,
    timestampUs: 33333,
    payload: new Uint8Array(2500).fill(0x42),
  })
  assert.equal(bigFrame.length, 3)

  const rx = new CallV4Receiver(roomTag)
  assert.equal(rx.receive(bigFrame[0], 1000), null)
  assert.equal(rx.receive(bigFrame[2], 1005), null)
  const nacks = rx.missingNacks(1060)
  assert.equal(nacks.length, 1)
  assert.deepEqual(nacks[0].missing, [1])
  const completed = rx.receive(bigFrame[1], 1070)
  assert.ok(completed && completed.payload.length === 2500)
  // Stale partial expires after 250ms
  const staleFrame = encodeCallV4({
    roomTag,
    senderTag,
    trackId: TRACK_VIDEO_HIGH,
    flags: FLAG_ENCRYPTED,
    keyEpoch: 1,
    seq: 8,
    timestampUs: 66666,
    payload: new Uint8Array(2500).fill(0x43),
  })
  assert.equal(rx.receive(staleFrame[0], 2000), null)
  assert.equal(rx.receive(staleFrame[1], 2400), null)
  assert.equal(rx.receive(staleFrame[2], 2405), null)

  let nackDelivered = 0
  let keyframeRequests = 0
  const fwd = new CallForwarder({
    roomTag,
    sendDatagram: async () => { nackDelivered++ },
    onKeyframeNeeded: () => { keyframeRequests++ },
  })
  fwd.setSubscriptions(subPeer, [{ senderTag, tracks: [TRACK_VIDEO_HIGH, TRACK_SCREEN] }])
  for (const pkt of bigFrame) await fwd.ingestDatagram(senderPeer, pkt, 1000)
  const repaired = await fwd.handleNack(subPeer, { senderTag, trackId: TRACK_VIDEO_HIGH, seq: 7, missing: [1] }, 1050)
  assert.equal(repaired, 1)
  assert.equal(fwd.stats().nacksServedLocally, 1)
  assert.equal(fwd.handleKeyframeRequest(senderTag, TRACK_VIDEO_HIGH, 1000), true)
  assert.equal(fwd.handleKeyframeRequest(senderTag, TRACK_VIDEO_HIGH, 1100), false)
  assert.equal(fwd.stats().keyframesCoalesced, 1)
  assert.equal(keyframeRequests, 1)
  assert.ok(nackDelivered >= 4)
  fwd.clear()

  // 5. SenderKeyRing epoch rotation locks out removed peer
  const ringA = new SenderKeyRing(roomTag)
  const ringRemoved = new SenderKeyRing(roomTag)
  const ep1 = ringA.rotateLocalEpoch()
  ringRemoved.installRemoteKey(senderTag, ep1.epoch, ep1.secret, 1000)
  const ep2 = ringA.rotateLocalEpoch()
  const hdr2 = { roomTag, senderTag, trackId: TRACK_VIDEO_HIGH, flags: FLAG_ENCRYPTED | FLAG_DISCARDABLE, keyEpoch: ep2.epoch, seq: 9, timestampUs: 99999 }
  const ct2 = sealCallV4Frame(ringA.localMediaKey(), hdr2, new Uint8Array([1, 2, 3, 4]))
  assert.equal(ringRemoved.remoteMediaKey(senderTag, ep2.epoch, 1000), undefined)
  assert.equal(openCallV4Frame(ringRemoved.remoteMediaKey(senderTag, ep1.epoch, 1000), hdr2, ct2), null)
})

test('Track-aware sharding splits HD video and screen across 3 helpers in a 16-peer room while keeping audio consolidated', () => {
  assert.equal(HIGH_BITRATE_TARGET_FANOUT, 5)
  assert.equal(routeOptionsForTrack(TRACK_AUDIO).targetFanout, undefined)
  assert.equal(routeOptionsForTrack(TRACK_VIDEO_LOW).targetFanout, undefined)
  assert.equal(routeOptionsForTrack(TRACK_VIDEO_HIGH).targetFanout, 5)
  assert.equal(routeOptionsForTrack(TRACK_SCREEN).targetFanout, 5)

  const peers = Array.from({ length: 16 }, (_, i) => `02${(i + 1).toString(16).padStart(8, '0').padEnd(64, '0')}`)
  const tags = peers.map(p => senderTagFromPeer(p))
  const topo = new CallTopology(peers[15])
  for (let i = 0; i < 16; i++) {
    topo.updateCapability({
      peer: peers[i],
      direct: true,
      rttMs: 20,
      uplinkKbps: i < 4 ? 30_000 : 4_000,
      mobile: i >= 4,
      background: false,
      maxFanout: i < 4 ? 16 : 0,
    })
  }
  const audioUploads = topo.senderUploadHelpersForTrack(peers[5], tags[5], TRACK_AUDIO, 0)
  const lowUploads = topo.senderUploadHelpersForTrack(peers[5], tags[5], TRACK_VIDEO_LOW, 0)
  const highUploads = topo.senderUploadHelpersForTrack(peers[5], tags[5], TRACK_VIDEO_HIGH, 0)
  const screenUploads = topo.senderUploadHelpersForTrack(peers[5], tags[5], TRACK_SCREEN, 0)

  assert.equal(audioUploads.length, 1)
  assert.deepEqual(lowUploads, audioUploads)
  assert.equal(highUploads.length, 3)
  assert.deepEqual(screenUploads, highUploads)
  // Audio helper is always a prefix of HD upload helpers -> zero unnecessary extra links when listener prefers it.
  assert.equal(highUploads[0], audioUploads[0])

  const hdHelpersUsed = new Set()
  for (let l = 4; l < 16; l++) {
    if (l === 5) continue
    const r = topo.listenerHelperForTrack(peers[5], tags[5], TRACK_VIDEO_HIGH, peers[l], 0)
    assert.equal(r.mode, 'assisted')
    assert.ok(r.primary && highUploads.includes(r.primary))
    assert.ok(r.standby && highUploads.includes(r.standby) && r.standby !== r.primary)
    hdHelpersUsed.add(r.primary)
  }
  assert.ok(hdHelpersUsed.size >= 2, `expected HD viewers spread across multiple helpers, got ${hdHelpersUsed.size}`)
})

test('VoiceCompressor boosts quiet speech without pumping room noise, limits shouts, and supports bit-exact bypass', () => {
  const sineFrame = (amp, freqHz, sampleRate, len, phaseStart) => {
    const out = new Float32Array(len)
    for (let i = 0; i < len; i++) {
      out[i] = amp * Math.sin((2 * Math.PI * freqHz * (phaseStart + i)) / sampleRate)
    }
    return out
  }

  const comp = new VoiceCompressor()
  let noiseStats = null
  for (let i = 0; i < 30; i++) {
    noiseStats = comp.processInPlace(sineFrame(0.0008, 300, 48_000, 960, i * 960))
  }
  assert.equal(noiseStats.voiceActive, false)
  assert.ok(Math.abs(noiseStats.gainDb) < 0.5)
  assert.ok(noiseStats.outputRms < 0.0015)

  let quietStats = null
  for (let i = 0; i < 30; i++) {
    quietStats = comp.processInPlace(sineFrame(0.02, 440, 48_000, 960, i * 960))
  }
  assert.equal(quietStats.voiceActive, true)
  assert.ok(quietStats.gainDb > 12.0, `expected >12 dB boost, got ${quietStats.gainDb}`)
  assert.ok(quietStats.outputRms > 0.09 && quietStats.outputRms < 0.22)

  let maxPeak = 0
  let loudStats = null
  for (let i = 0; i < 15; i++) {
    const shout = sineFrame(0.95, 440, 48_000, 960, i * 960)
    loudStats = comp.processInPlace(shout)
    for (let j = 0; j < shout.length; j++) maxPeak = Math.max(maxPeak, Math.abs(shout[j]))
  }
  assert.equal(loudStats.voiceActive, true)
  assert.ok(loudStats.gainDb < -3.0, `expected downward compression, got ${loudStats.gainDb}`)
  assert.ok(maxPeak <= 0.901, `expected peak <= ceiling, got ${maxPeak}`)

  // Bypass leaves samples bit-exact while still reporting adaptive VAD.
  const bypass = new VoiceCompressor({ enabled: false })
  const orig = sineFrame(0.02, 440, 48_000, 960, 0)
  const copy = new Float32Array(orig)
  const stats = bypass.processInPlace(copy)
  assert.deepEqual(copy, orig)
  assert.equal(stats.gainDb, 0)
  assert.equal(stats.voiceActive, true)
})
