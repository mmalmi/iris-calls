import assert from 'node:assert/strict'
import { performance } from 'node:perf_hooks'
import { identityFromSecretKey, toHex } from '../ts/node_modules/@fips/core/dist/index.js'
import {
  ActiveAudioSelector,
  CallForwarder,
  CallTopology,
  CallV4Receiver,
  FLAG_ENCRYPTED,
  FLAG_KEYFRAME,
  OriginCommitSigner,
  OriginCommitVerifier,
  SenderKeyRing,
  TRACK_AUDIO,
  TRACK_VIDEO_HIGH,
  TRACK_VIDEO_LOW,
  computeRoomTag,
  decodeCallV4Bundle,
  decodeOriginCommitBinary,
  encodeCallMedia,
  encodeCallV4,
  encodeOriginCommitBinary,
  isCallV4Bundle,
  openCallV4Frame,
  quantizeRttMs,
  sealCallV4Frame,
  senderTagFromPeer,
} from '../ts/dist/index.js'

const toMbps = bytesPerSec => Number(((bytesPerSec * 8) / 1_000_000).toFixed(3))
const round = (v, d = 2) => Number(v.toFixed(d))

async function makeIdentities(n, salt) {
  return Promise.all(Array.from({ length: n }, (_, i) => {
    const secret = new Uint8Array(32)
    secret[31] = i + 1
    secret[0] = (i * salt + 11) & 0xff
    return identityFromSecretKey(secret)
  }))
}

async function sim20pInteractiveAnd50pStage() {
  const room = 'be'.repeat(16)
  const roomTag = computeRoomTag(room)
  const N = 20
  const HD_FPS = 30
  const HD_FRAME_BYTES = 5000
  const LOW_FPS = 15
  const LOW_FRAME_BYTES = 1250
  const AUDIO_FPS = 50
  const AUDIO_SPEECH_BYTES = 80
  const AUDIO_DTX_BYTES = 1
  const ACTIVE_SPEAKERS = 3
  const VISIBLE_THUMBNAILS = 8

  // Baseline: legacy IC03 full mesh
  const beforeT0 = performance.now()
  let beforePerSenderUploadBytes = 0
  let beforePerSenderUploadPkts = 0
  for (let f = 0; f < HD_FPS; f++) {
    const pkts = encodeCallMedia(room, { kind: 2, key: f === 0, seq: f, timestamp: f * 33333, bytes: new Uint8Array(HD_FRAME_BYTES) })
    for (const p of pkts) {
      beforePerSenderUploadBytes += p.byteLength * (N - 1)
      beforePerSenderUploadPkts += N - 1
    }
  }
  for (let f = 0; f < AUDIO_FPS; f++) {
    const pkts = encodeCallMedia(room, { kind: 1, key: true, seq: f, timestamp: f * 20000, bytes: new Uint8Array(AUDIO_SPEECH_BYTES) })
    for (const p of pkts) {
      beforePerSenderUploadBytes += p.byteLength * (N - 1)
      beforePerSenderUploadPkts += N - 1
    }
  }
  let beforeSilentAudioBytes = 0
  for (let f = 0; f < AUDIO_FPS; f++) {
    const pkts = encodeCallMedia(room, { kind: 1, key: true, seq: f, timestamp: f * 20000, bytes: new Uint8Array(AUDIO_DTX_BYTES) })
    for (const p of pkts) beforeSilentAudioBytes += p.byteLength * (N - 1)
  }
  const beforeCpuMs = performance.now() - beforeT0

  // After: IC04 E2EE + Subscriptions + Depth-2 Sharded Helpers
  const identities = await makeIdentities(N, 17)
  const peers = identities.map(id => `02${toHex(id.publicKey).slice(2)}`)
  const tags = peers.map(p => senderTagFromPeer(p))

  const afterT0 = performance.now()
  const topo = new CallTopology(peers[0])
  for (let i = 0; i < N; i++) {
    topo.updateCapability({
      peer: peers[i],
      direct: true,
      rttMs: 20,
      uplinkKbps: i < 4 ? 50_000 : 3_000,
      mobile: i >= 4,
      background: false,
      maxFanout: i < 4 ? 10 : 0,
    })
  }

  const helperUploadBytes = new Map()
  const leafDownloadBytes = new Map()
  const forwarders = new Map()
  for (let h = 0; h < 4; h++) {
    const helperPeer = peers[h]
    helperUploadBytes.set(helperPeer, 0)
    forwarders.set(helperPeer, new CallForwarder({
      roomTag,
      sendDatagram: async (dst, payload) => {
        helperUploadBytes.set(helperPeer, (helperUploadBytes.get(helperPeer) ?? 0) + payload.byteLength)
        leafDownloadBytes.set(dst, (leafDownloadBytes.get(dst) ?? 0) + payload.byteLength)
      },
    }))
  }

  for (let v = 0; v < N; v++) {
    const viewer = peers[v]
    const byHelper = new Map()
    const addSub = (helper, senderTag, track) => {
      const list = byHelper.get(helper) ?? []
      const existing = list.find(e => e.senderTag === senderTag)
      if (existing) {
        if (!existing.tracks.includes(track)) existing.tracks.push(track)
      } else {
        list.push({ senderTag, tracks: [track] })
      }
      byHelper.set(helper, list)
    }
    for (let s = 0; s < N; s++) {
      if (s === v) continue
      const senderHelper = topo.routeForSender(peers[s], tags[s], 0).primary
      addSub(senderHelper, tags[s], TRACK_AUDIO)
      if (s === 0) {
        const hdHelper = topo.stageHelperForListener(peers[0], viewer, 0, 4) ?? senderHelper
        addSub(hdHelper, tags[0], TRACK_VIDEO_HIGH)
      } else if (s <= VISIBLE_THUMBNAILS) {
        addSub(senderHelper, tags[s], TRACK_VIDEO_LOW)
      }
    }
    for (const [helper, entries] of byHelper) {
      forwarders.get(helper).setSubscriptions(viewer, entries)
    }
  }

  const ring = new SenderKeyRing(roomTag)
  const ep = ring.rotateLocalEpoch()
  const mediaKey = ring.localMediaKey()
  const senderUploadBytes = new Array(N).fill(0)
  const hdPayload = new Uint8Array(HD_FRAME_BYTES).fill(0x33)
  const lowPayload = new Uint8Array(LOW_FRAME_BYTES).fill(0x44)
  const audioPayload = new Uint8Array(AUDIO_SPEECH_BYTES).fill(0x55)

  for (let s = 0; s < N; s++) {
    const active = [...forwarders.entries()].filter(([, fwd]) => fwd.upstreamTracks(tags[s]).length > 0)
    const wantHigh = active.filter(([, fwd]) => fwd.upstreamTracks(tags[s]).includes(TRACK_VIDEO_HIGH))
    const wantLow = active.filter(([, fwd]) => fwd.upstreamTracks(tags[s]).includes(TRACK_VIDEO_LOW))
    const wantAudio = active.filter(([, fwd]) => fwd.upstreamTracks(tags[s]).includes(TRACK_AUDIO))

    if (wantHigh.length) {
      for (let f = 0; f < HD_FPS; f++) {
        const hdr = { roomTag, senderTag: tags[s], trackId: TRACK_VIDEO_HIGH, flags: (f === 0 ? FLAG_KEYFRAME : 0) | FLAG_ENCRYPTED, keyEpoch: ep.epoch, seq: f, timestampUs: f * 33333 }
        const sealed = sealCallV4Frame(mediaKey, hdr, hdPayload)
        const pkts = encodeCallV4({ ...hdr, payload: sealed })
        for (const [, fwd] of wantHigh) {
          for (const pkt of pkts) {
            senderUploadBytes[s] += pkt.byteLength
            await fwd.ingestDatagram(peers[s], pkt, f * 33)
          }
        }
      }
    }
    if (wantLow.length) {
      for (let f = 0; f < LOW_FPS; f++) {
        const hdr = { roomTag, senderTag: tags[s], trackId: TRACK_VIDEO_LOW, flags: (f === 0 ? FLAG_KEYFRAME : 0) | FLAG_ENCRYPTED, keyEpoch: ep.epoch, seq: f, timestampUs: f * 66666 }
        const sealed = sealCallV4Frame(mediaKey, hdr, lowPayload)
        const pkts = encodeCallV4({ ...hdr, payload: sealed })
        for (const [, fwd] of wantLow) {
          for (const pkt of pkts) {
            senderUploadBytes[s] += pkt.byteLength
            await fwd.ingestDatagram(peers[s], pkt, f * 66)
          }
        }
      }
    }
    if (s < ACTIVE_SPEAKERS && wantAudio.length) {
      for (let f = 0; f < AUDIO_FPS; f++) {
        const hdr = { roomTag, senderTag: tags[s], trackId: TRACK_AUDIO, flags: FLAG_ENCRYPTED, keyEpoch: ep.epoch, seq: f, timestampUs: f * 20000 }
        const sealed = sealCallV4Frame(mediaKey, hdr, audioPayload)
        const pkts = encodeCallV4({ ...hdr, payload: sealed })
        for (const [, fwd] of wantAudio) {
          for (const pkt of pkts) {
            senderUploadBytes[s] += pkt.byteLength
            await fwd.ingestDatagram(peers[s], pkt, f * 20)
          }
        }
      }
    }
  }
  const afterCpuMs = performance.now() - afterT0

  // 50-person stage mode (depth <= 2)
  const stagePeers = Array.from({ length: 50 }, (_, i) => `02${(i + 1).toString(16).padStart(64, '0')}`)
  const stageTopo = new CallTopology(stagePeers[0])
  stageTopo.updateCapability({ peer: stagePeers[0], direct: true, rttMs: 20, uplinkKbps: 10_000, mobile: false, background: false, maxFanout: 4 })
  for (let i = 1; i <= 4; i++) {
    stageTopo.updateCapability({ peer: stagePeers[i], direct: true, rttMs: 20, uplinkKbps: 50_000, mobile: false, background: false, maxFanout: 16 })
  }
  for (let i = 5; i < 50; i++) {
    stageTopo.updateCapability({ peer: stagePeers[i], direct: true, rttMs: 35, uplinkKbps: 2_000, mobile: true, background: false, maxFanout: 0 })
  }
  const presenterHelpers = stageTopo.stagePresenterHelpers(stagePeers[0], 0, 4)
  const stageHelperLoad = new Map()
  for (let i = 5; i < 50; i++) {
    const h = stageTopo.stageHelperForListener(stagePeers[0], stagePeers[i], 0, 4)
    stageHelperLoad.set(h, (stageHelperLoad.get(h) ?? 0) + 1)
  }

  const res = {
    before_mesh_upload_mbps: toMbps(beforePerSenderUploadBytes),
    before_mesh_pkts_s: beforePerSenderUploadPkts,
    before_silent_kbps: round((beforeSilentAudioBytes * 8) / 1000, 1),
    before_cpu_ms: round(beforeCpuMs),
    after_hd_speaker_upload_mbps: toMbps(senderUploadBytes[0]),
    after_thumb_upload_mbps: toMbps(senderUploadBytes[1]),
    after_offscreen_silent_mbps: toMbps(senderUploadBytes[15]),
    after_leaf_download_mbps: toMbps(leafDownloadBytes.get(peers[10]) ?? 0),
    after_peak_helper_mbps: toMbps(Math.max(...helperUploadBytes.values())),
    after_1s_sim_cpu_ms: round(afterCpuMs),
    stage50_presenter_helpers: presenterHelpers.length,
    stage50_max_listeners_per_helper: Math.max(...stageHelperLoad.values()),
  }

  assert.ok(res.before_mesh_upload_mbps > 23)
  assert.ok(res.after_hd_speaker_upload_mbps < 4.5)
  assert.ok(res.after_thumb_upload_mbps < 0.25)
  assert.equal(res.after_offscreen_silent_mbps, 0)
  assert.ok(res.after_leaf_download_mbps < 3.0)
  assert.ok(res.after_peak_helper_mbps < 22)
  assert.equal(res.stage50_presenter_helpers, 4)
  assert.ok(res.stage50_max_listeners_per_helper <= 12)
  return res
}

async function simVideoProductionRouting() {
  // Measures ACTUAL production routing (listenerHelperForSender) for 16p interactive, 20p interactive,
  // and 50p stage HD video (1.2 Mbps HD = 30fps x 5KB, 150 kbps low = 15fps x 1.25KB).
  const runScenario = async (n, helpers, thumbnails, salt) => {
    const room = `vid-${n}-${helpers}`
    const roomTag = computeRoomTag(room)
    const ids = await makeIdentities(n, salt)
    const peers = ids.map(id => `02${toHex(id.publicKey).slice(2)}`)
    const tags = peers.map(p => senderTagFromPeer(p))
    const topo = new CallTopology(peers[0])
    for (let i = 0; i < n; i++) {
      topo.updateCapability({
        peer: peers[i],
        direct: true,
        rttMs: 20,
        uplinkKbps: i < helpers ? 50_000 : 4_000,
        mobile: i >= helpers,
        background: false,
        maxFanout: i < helpers ? 24 : 0,
      })
    }
    const helperOutBytes = new Map()
    const helperOutPkts = new Map()
    const forwarders = new Map()
    for (let h = 0; h < helpers; h++) {
      const hp = peers[h]
      helperOutBytes.set(hp, 0)
      helperOutPkts.set(hp, 0)
      forwarders.set(hp, new CallForwarder({
        roomTag,
        sendDatagram: async (_dst, payload) => {
          helperOutBytes.set(hp, helperOutBytes.get(hp) + payload.byteLength)
          helperOutPkts.set(hp, helperOutPkts.get(hp) + 1)
        },
      }))
    }
    // Presenter is a leaf peer (peers[helpers]) for worst-case fanout; peers[helpers+1..+thumbnails] send low thumbs.
    const presenterIdx = helpers
    for (let v = 0; v < n; v++) {
      const viewer = peers[v]
      const byHelper = new Map()
      const addSub = (hp, senderTag, track) => {
        const list = byHelper.get(hp) ?? []
        const existing = list.find(e => e.senderTag === senderTag)
        if (existing) {
          if (!existing.tracks.includes(track)) existing.tracks.push(track)
        } else {
          list.push({ senderTag, tracks: [track] })
        }
        byHelper.set(hp, list)
      }
      if (v !== presenterIdx) {
        const hdRoute = topo.listenerHelperForTrack(peers[presenterIdx], tags[presenterIdx], TRACK_VIDEO_HIGH, viewer, 0)
        if (hdRoute.mode === 'assisted' && hdRoute.primary) {
          addSub(hdRoute.primary, tags[presenterIdx], TRACK_VIDEO_HIGH)
        }
      }
      for (let t = 1; t <= thumbnails && presenterIdx + t < n; t++) {
        const sIdx = presenterIdx + t
        if (v === sIdx) continue
        const lowRoute = topo.listenerHelperForTrack(peers[sIdx], tags[sIdx], TRACK_VIDEO_LOW, viewer, 0)
        if (lowRoute.mode === 'assisted' && lowRoute.primary) {
          addSub(lowRoute.primary, tags[sIdx], TRACK_VIDEO_LOW)
        }
      }
      for (const [hp, entries] of byHelper) forwarders.get(hp).setSubscriptions(viewer, entries)
    }

    const ring = new SenderKeyRing(roomTag)
    const ep = ring.rotateLocalEpoch()
    const key = ring.localMediaKey()
    const hdPlain = new Uint8Array(5000).fill(0x33)
    const lowPlain = new Uint8Array(1250).fill(0x44)
    let presenterUploadBytes = 0
    const hdHelpers = [...forwarders.entries()].filter(([, f]) => f.upstreamTracks(tags[presenterIdx]).includes(TRACK_VIDEO_HIGH))

    const t0 = performance.now()
    for (let f = 0; f < 30; f++) {
      const hdr = { roomTag, senderTag: tags[presenterIdx], trackId: TRACK_VIDEO_HIGH, flags: (f === 0 ? FLAG_KEYFRAME : 0) | FLAG_ENCRYPTED, keyEpoch: ep.epoch, seq: f + 1, timestampUs: f * 33_333 }
      const pkts = encodeCallV4({ ...hdr, payload: sealCallV4Frame(key, hdr, hdPlain) })
      for (const [, fwd] of hdHelpers) {
        for (const pkt of pkts) {
          presenterUploadBytes += pkt.byteLength
          await fwd.ingestDatagram(peers[presenterIdx], pkt, f * 33)
        }
      }
    }
    for (let t = 1; t <= thumbnails && presenterIdx + t < n; t++) {
      const sIdx = presenterIdx + t
      const lowHelpers = [...forwarders.entries()].filter(([, f]) => f.upstreamTracks(tags[sIdx]).includes(TRACK_VIDEO_LOW))
      for (let f = 0; f < 15; f++) {
        const hdr = { roomTag, senderTag: tags[sIdx], trackId: TRACK_VIDEO_LOW, flags: (f === 0 ? FLAG_KEYFRAME : 0) | FLAG_ENCRYPTED, keyEpoch: ep.epoch, seq: f + 1, timestampUs: f * 66_666 }
        const pkts = encodeCallV4({ ...hdr, payload: sealCallV4Frame(key, hdr, lowPlain) })
        for (const [, fwd] of lowHelpers) {
          for (const pkt of pkts) await fwd.ingestDatagram(peers[sIdx], pkt, f * 66)
        }
      }
    }
    const cpuMs = performance.now() - t0
    for (const fwd of forwarders.values()) fwd.clear()

    return {
      hd_upload_helpers: hdHelpers.length,
      presenter_upload_mbps: toMbps(presenterUploadBytes),
      peak_helper_mbps: toMbps(Math.max(...helperOutBytes.values())),
      peak_helper_pkts_s: Math.max(...helperOutPkts.values()),
      sim_1s_cpu_ms: round(cpuMs),
    }
  }

  const out = {
    interactive_16p_1hd_8low_4helpers: await runScenario(16, 4, 8, 37),
    interactive_20p_1hd_8low_4helpers: await runScenario(20, 4, 8, 41),
    stage_50p_1hd_8helpers: await runScenario(50, 8, 0, 43),
  }
  assert.equal(out.interactive_16p_1hd_8low_4helpers.hd_upload_helpers, 3)
  assert.ok(out.interactive_16p_1hd_8low_4helpers.peak_helper_mbps < 15.0)
  assert.equal(out.interactive_20p_1hd_8low_4helpers.hd_upload_helpers, 4)
  assert.ok(out.interactive_20p_1hd_8low_4helpers.peak_helper_mbps < 16.0)
  assert.equal(out.stage_50p_1hd_8helpers.hd_upload_helpers, 4)
  assert.ok(out.stage_50p_1hd_8helpers.peak_helper_mbps < 20.0)
  return out
}

async function sim64p10Talkers() {
  const room = '64'.repeat(16)
  const roomTag = computeRoomTag(room)
  const N = 64
  const HELPERS = 8
  const TALKERS = 10
  const AUDIO_FPS = 50
  const AUDIO_BYTES = 60
  const rawSpeech = new Uint8Array(AUDIO_BYTES).fill(0x5a)

  let beforeSpeakerBytes = 0
  let beforeSpeakerPkts = 0
  for (let f = 0; f < AUDIO_FPS; f++) {
    const pkts = encodeCallMedia(room, { kind: 1, key: true, seq: f, timestamp: f * 20_000, bytes: rawSpeech })
    for (const p of pkts) {
      beforeSpeakerBytes += p.byteLength * (N - 1)
      beforeSpeakerPkts += N - 1
    }
  }

  const identities = await makeIdentities(N, 29)
  const peers = identities.map(id => `02${toHex(id.publicKey).slice(2)}`)
  const tags = peers.map(p => senderTagFromPeer(p))
  const talkerIndices = Array.from({ length: TALKERS }, (_, i) => HELPERS + i)

  const t0 = performance.now()
  const topo = new CallTopology(peers[0])
  for (let i = 0; i < N; i++) {
    topo.updateCapability({
      peer: peers[i],
      direct: true,
      rttMs: quantizeRttMs(20),
      uplinkKbps: i < HELPERS ? 50_000 : 4_000,
      mobile: i >= HELPERS,
      background: false,
      maxFanout: i < HELPERS ? 24 : 0,
    })
  }

  const helperOutBytes = new Map()
  const helperOutPkts = new Map()
  const listenerInBytes = new Map()
  const listenerInPkts = new Map()
  const forwarders = new Map()
  for (let h = 0; h < HELPERS; h++) {
    const hp = peers[h]
    helperOutBytes.set(hp, 0)
    helperOutPkts.set(hp, 0)
    forwarders.set(hp, new CallForwarder({
      roomTag,
      audioBundleWindowMs: 20,
      bundleAllSubscribers: true,
      maxConcurrentAudioSpeakers: 10,
      sendDatagram: async (dst, payload) => {
        helperOutBytes.set(hp, (helperOutBytes.get(hp) ?? 0) + payload.byteLength)
        helperOutPkts.set(hp, (helperOutPkts.get(hp) ?? 0) + 1)
        listenerInBytes.set(dst, (listenerInBytes.get(dst) ?? 0) + payload.byteLength)
        listenerInPkts.set(dst, (listenerInPkts.get(dst) ?? 0) + 1)
        if (isCallV4Bundle(payload)) {
          const items = decodeCallV4Bundle(payload, roomTag)
          if (!items || items.length < 2) throw new Error('Invalid IC4B bundle')
        }
      },
    }))
  }

  // Receiver-side top-4 active audio selector
  const selector = new ActiveAudioSelector({ maxSpeakers: 4 })
  for (let s = 0; s < TALKERS; s++) {
    selector.reportActivity(peers[HELPERS + s], 0.05 + s * 0.02, 0, 1000)
  }
  const top4Peers = [...selector.select(1000)]
  const top4Indices = top4Peers.map(p => peers.indexOf(p))

  let totalLeafHelperLinksTop4 = 0
  let maxLeafHelperLinksTop4 = 0
  const helperSubCountsTop4 = new Map()
  for (let v = 0; v < N; v++) {
    const viewer = peers[v]
    const byHelper = new Map()
    for (const sIdx of top4Indices) {
      if (sIdx === v) continue
      const route = topo.listenerHelperForSender(peers[sIdx], tags[sIdx], viewer, 0)
      if (route.mode === 'assisted' && route.primary) {
        const list = byHelper.get(route.primary) ?? []
        list.push({ senderTag: tags[sIdx], tracks: [TRACK_AUDIO] })
        byHelper.set(route.primary, list)
      }
    }
    if (v >= HELPERS) {
      totalLeafHelperLinksTop4 += byHelper.size
      if (byHelper.size > maxLeafHelperLinksTop4) maxLeafHelperLinksTop4 = byHelper.size
    }
    for (const [hp, entries] of byHelper) {
      helperSubCountsTop4.set(hp, (helperSubCountsTop4.get(hp) ?? 0) + entries.length)
      forwarders.get(hp).setSubscriptions(viewer, entries)
    }
  }

  const ring = new SenderKeyRing(roomTag)
  const ep = ring.rotateLocalEpoch()
  const mediaKey = ring.localMediaKey()
  const signers = new Map(talkerIndices.map(idx => [idx, new OriginCommitSigner(identities[idx], roomTag, tags[idx])]))
  const speakerUploadBytes = new Map(talkerIndices.map(i => [i, 0]))
  const speakerUploadPkts = new Map(talkerIndices.map(i => [i, 0]))
  let unbundledHelperPkts = 0

  for (let tick = 0; tick < AUDIO_FPS; tick++) {
    const nowMs = tick * 20
    for (const sIdx of talkerIndices) {
      const spkPeer = peers[sIdx]
      const hdr = { roomTag, senderTag: tags[sIdx], trackId: TRACK_AUDIO, flags: FLAG_ENCRYPTED, keyEpoch: ep.epoch, seq: tick, timestampUs: tick * 20_000 }
      const sealed = sealCallV4Frame(mediaKey, hdr, rawSpeech)
      const signer = signers.get(sIdx)
      signer.record(hdr, sealed)
      const pkts = encodeCallV4({ ...hdr, payload: sealed })
      for (const hp of topo.senderUploadHelpers(spkPeer, tags[sIdx], nowMs)) {
        const fwd = forwarders.get(hp)
        if (!fwd.upstreamTracks(tags[sIdx]).includes(TRACK_AUDIO)) continue
        unbundledHelperPkts += fwd.subscribersFor(tags[sIdx], TRACK_AUDIO).length
        for (const pkt of pkts) {
          speakerUploadBytes.set(sIdx, speakerUploadBytes.get(sIdx) + pkt.byteLength)
          speakerUploadPkts.set(sIdx, speakerUploadPkts.get(sIdx) + 1)
          await fwd.ingestDatagram(spkPeer, pkt, nowMs)
        }
      }
      if (signer.pendingCount >= 16) {
        const bin = encodeOriginCommitBinary(roomTag, signer.flush())
        speakerUploadBytes.set(sIdx, speakerUploadBytes.get(sIdx) + bin.byteLength)
        speakerUploadPkts.set(sIdx, speakerUploadPkts.get(sIdx) + 1)
      }
    }
    for (const fwd of forwarders.values()) await fwd.flushAudioBundles(undefined, nowMs + 20)
  }
  const sim1sCpuMs = performance.now() - t0

  // Uncapped 10 simultaneous shouting talkers
  let uncappedUnbundledPkts = 0
  let uncappedBundledPkts = 0
  let totalLeafHelperLinks10 = 0
  let maxLeafHelperLinks10 = 0
  const uncappedHelperOutPkts = new Map()
  const uncappedLeafInPkts = new Map()
  const uncappedForwarders = new Map()
  for (let h = 0; h < HELPERS; h++) {
    const hp = peers[h]
    uncappedHelperOutPkts.set(hp, 0)
    uncappedForwarders.set(hp, new CallForwarder({
      roomTag,
      audioBundleWindowMs: 20,
      bundleAllSubscribers: true,
      maxConcurrentAudioSpeakers: 10,
      sendDatagram: async (dst) => {
        uncappedBundledPkts++
        uncappedHelperOutPkts.set(hp, uncappedHelperOutPkts.get(hp) + 1)
        uncappedLeafInPkts.set(dst, (uncappedLeafInPkts.get(dst) ?? 0) + 1)
      },
    }))
  }
  for (let v = 0; v < N; v++) {
    const viewer = peers[v]
    const byHelper = new Map()
    for (const sIdx of talkerIndices) {
      if (sIdx === v) continue
      const route = topo.listenerHelperForSender(peers[sIdx], tags[sIdx], viewer, 0)
      if (route.mode === 'assisted' && route.primary) {
        const list = byHelper.get(route.primary) ?? []
        list.push({ senderTag: tags[sIdx], tracks: [TRACK_AUDIO] })
        byHelper.set(route.primary, list)
      }
    }
    if (v >= HELPERS) {
      totalLeafHelperLinks10 += byHelper.size
      if (byHelper.size > maxLeafHelperLinks10) maxLeafHelperLinks10 = byHelper.size
    }
    for (const [hp, entries] of byHelper) uncappedForwarders.get(hp).setSubscriptions(viewer, entries)
  }
  for (let tick = 0; tick < 10; tick++) {
    const nowMs = tick * 20
    for (const sIdx of talkerIndices) {
      const hdr = { roomTag, senderTag: tags[sIdx], trackId: TRACK_AUDIO, flags: FLAG_ENCRYPTED, keyEpoch: ep.epoch, seq: 1000 + tick, timestampUs: tick * 20_000 }
      const pkt = encodeCallV4({ ...hdr, payload: sealCallV4Frame(mediaKey, hdr, rawSpeech) })[0]
      for (const hp of topo.senderUploadHelpers(peers[sIdx], tags[sIdx], nowMs)) {
        const fwd = uncappedForwarders.get(hp)
        uncappedUnbundledPkts += fwd.subscribersFor(tags[sIdx], TRACK_AUDIO).length
        await fwd.ingestDatagram(peers[sIdx], pkt, nowMs)
      }
    }
    for (const fwd of uncappedForwarders.values()) await fwd.flushAudioBundles(undefined, nowMs + 20)
  }

  for (const fwd of forwarders.values()) fwd.clear()
  for (const fwd of uncappedForwarders.values()) fwd.clear()

  const totalBundledHelperPkts = [...helperOutPkts.values()].reduce((a, b) => a + b, 0)
  const leafCount = N - HELPERS
  const avgLeafInPktsTop4 = round(
    peers.slice(HELPERS).reduce((s, p) => s + (listenerInPkts.get(p) ?? 0), 0) / leafCount,
    1,
  )
  const avgLeafInPkts10PerSec = round(
    (peers.slice(HELPERS).reduce((s, p) => s + (uncappedLeafInPkts.get(p) ?? 0), 0) / leafCount) * 5,
    1,
  )

  const res = {
    before_mesh_speaker_mbps: toMbps(beforeSpeakerBytes),
    before_mesh_speaker_pkts_s: beforeSpeakerPkts,
    top4_speaker_upload_mbps: toMbps(Math.max(...speakerUploadBytes.values())),
    top4_speaker_upload_pkts_s: Math.max(...speakerUploadPkts.values()),
    top4_peak_helper_mbps: toMbps(Math.max(...helperOutBytes.values())),
    top4_peak_helper_pkts_s: Math.max(...helperOutPkts.values()),
    top4_total_helper_pkts_unbundled: unbundledHelperPkts,
    top4_total_helper_pkts_bundled: totalBundledHelperPkts,
    top4_bundle_reduction_pct: round(((unbundledHelperPkts - totalBundledHelperPkts) / Math.max(1, unbundledHelperPkts)) * 100, 1),
    top4_avg_leaf_in_pkts_s: avgLeafInPktsTop4,
    top4_avg_leaf_helper_links: round(totalLeafHelperLinksTop4 / leafCount, 2),
    top4_max_leaf_helper_links: maxLeafHelperLinksTop4,
    top4_1s_sim_cpu_ms: round(sim1sCpuMs),
    uncapped10_bundle_reduction_pct: round(((uncappedUnbundledPkts - uncappedBundledPkts) / Math.max(1, uncappedUnbundledPkts)) * 100, 1),
    uncapped10_avg_leaf_in_pkts_s: avgLeafInPkts10PerSec,
    uncapped10_avg_leaf_helper_links: round(totalLeafHelperLinks10 / leafCount, 2),
    uncapped10_max_leaf_helper_links: maxLeafHelperLinks10,
    uncapped10_peak_helper_pkts_s: Math.max(...uncappedHelperOutPkts.values()) * 5,
  }

  assert.ok(res.top4_speaker_upload_mbps < 0.25)
  assert.ok(res.top4_peak_helper_mbps < 3.0)
  assert.ok(res.top4_peak_helper_pkts_s < 1500)
  assert.ok(res.top4_bundle_reduction_pct > 30)
  assert.ok(res.uncapped10_bundle_reduction_pct > 60)
  assert.ok(res.uncapped10_avg_leaf_helper_links < 4.0)
  return res
}

function simFailover() {
  const peers = Array.from({ length: 64 }, (_, i) => `02${(i + 1).toString(16).padStart(8, '0').padEnd(64, '0')}`)
  const tags = peers.map(p => senderTagFromPeer(p))
  const topo = new CallTopology(peers[63])
  for (let i = 0; i < 64; i++) {
    topo.updateCapability({
      peer: peers[i],
      direct: true,
      rttMs: 20,
      uplinkKbps: i < 8 ? 50_000 : 4_000,
      mobile: i >= 8,
      background: false,
      maxFanout: i < 8 ? 24 : 0,
    })
  }
  const sender = peers[20]
  const senderTag = tags[20]
  const listener = peers[63]
  const r0 = topo.listenerHelperForSender(sender, senderTag, listener, 0)
  const upload0 = topo.senderUploadHelpers(sender, senderTag, 0)
  assert.equal(r0.mode, 'assisted')
  assert.ok(upload0.includes(r0.primary) && upload0.includes(r0.standby))

  // 1-helper immediate WebRTC disconnect -> promotes warm standby already receiving sender
  assert.equal(topo.markDirectDisconnected(r0.primary, 1000), true)
  const r1 = topo.listenerHelperForSender(sender, senderTag, listener, 1000)
  const warmStandbyPromoted = r1.primary === r0.standby

  // 4-helper silent crash via stale liveness timeout
  const active = topo.eligibleHelpers(1000)
  for (const h of active) topo.recordPeerActivity(h, 1000)
  for (const h of active.slice(4)) topo.recordPeerActivity(h, 5000)
  const expired4 = topo.expireStaleHelpers(active, 4500, 6000)
  assert.equal(expired4.length, 4)
  const hAfter5 = topo.topologyHealth(6000)
  assert.equal(hAfter5.mode, 'assisted')
  assert.equal(hAfter5.eligibleHelpers, 3)

  // Drop remaining 3 helpers -> degraded mode (no 63x mesh blowup)
  for (const h of topo.eligibleHelpers(6000)) topo.markHelperUnhealthy(h, 6000)
  const hZero = topo.topologyHealth(6000)
  assert.equal(hZero.mode, 'degraded')
  assert.equal(hZero.recommendedAudioCap, 2)

  return {
    warm_standby_promoted_0_5_rtt: warmStandbyPromoted,
    remaining_after_5_drops: hAfter5.eligibleHelpers,
    zero_helper_mode: hZero.mode,
    zero_helper_audio_cap: hZero.recommendedAudioCap,
  }
}

async function microBenchmarks() {
  const roomTag = computeRoomTag('micro-bench-room')
  const [alice] = await makeIdentities(1, 31)
  const alicePeer = `02${toHex(alice.publicKey).slice(2)}`
  const aliceTag = senderTagFromPeer(alicePeer)
  const ring = new SenderKeyRing(roomTag)
  const { epoch } = ring.rotateLocalEpoch()
  const key = ring.localMediaKey()

  // 1. SFrame seal+open 5KB video
  const hdPlain = new Uint8Array(5000).fill(0xab)
  const hdHdr = { roomTag, senderTag: aliceTag, trackId: TRACK_VIDEO_HIGH, flags: FLAG_ENCRYPTED | FLAG_KEYFRAME, keyEpoch: epoch, seq: 1, timestampUs: 33333 }
  for (let i = 0; i < 200; i++) openCallV4Frame(key, hdHdr, sealCallV4Frame(key, hdHdr, hdPlain))
  let t0 = performance.now()
  const HD_ITERS = 2000
  for (let i = 0; i < HD_ITERS; i++) {
    hdHdr.seq = i + 1000
    const ct = sealCallV4Frame(key, hdHdr, hdPlain)
    const pt = openCallV4Frame(key, hdHdr, ct)
    if (!pt || pt.byteLength !== 5000) throw new Error('bad hd open')
  }
  const sframe5kbUs = ((performance.now() - t0) * 1000) / HD_ITERS

  // 2. SFrame seal+open 60B audio
  const audPlain = new Uint8Array(60).fill(0x5a)
  const audHdr = { roomTag, senderTag: aliceTag, trackId: TRACK_AUDIO, flags: FLAG_ENCRYPTED, keyEpoch: epoch, seq: 1, timestampUs: 20000 }
  for (let i = 0; i < 500; i++) openCallV4Frame(key, audHdr, sealCallV4Frame(key, audHdr, audPlain))
  t0 = performance.now()
  const AUD_ITERS = 10_000
  for (let i = 0; i < AUD_ITERS; i++) {
    audHdr.seq = i + 1000
    const ct = sealCallV4Frame(key, audHdr, audPlain)
    const pt = openCallV4Frame(key, audHdr, ct)
    if (!pt || pt.byteLength !== 60) throw new Error('bad aud open')
  }
  const sframe60bUs = ((performance.now() - t0) * 1000) / AUD_ITERS

  // 3. CallV4Receiver audio packets (10,000 frames across 10 senders)
  const rx = new CallV4Receiver(roomTag, true)
  const rxPackets = Array.from({ length: 10_000 }, (_, i) => {
    const senderTag = (aliceTag + (i % 10)) >>> 0
    return encodeCallV4({
      roomTag,
      senderTag,
      trackId: TRACK_AUDIO,
      flags: FLAG_ENCRYPTED,
      keyEpoch: epoch,
      seq: Math.floor(i / 10) + 1,
      timestampUs: i * 2000,
      payload: new Uint8Array(76).fill(i & 0xff),
    })[0]
  })
  // Warm up
  const warmRx = new CallV4Receiver(roomTag, true)
  for (let i = 0; i < 500; i++) {
    const f = warmRx.receive(rxPackets[i], i * 2)
    if (f) warmRx.acceptVerified(f, i * 2)
  }
  t0 = performance.now()
  for (let i = 0; i < rxPackets.length; i++) {
    const f = rx.receive(rxPackets[i], i * 2)
    if (!f || !rx.acceptVerified(f, i * 2)) throw new Error('rx failed')
  }
  const receiverAudioUs = ((performance.now() - t0) * 1000) / rxPackets.length

  // 4. CallForwarder ingest + IC4B bundle flush (50 ticks x 10 talkers x 16 subs)
  const subPeers = Array.from({ length: 16 }, (_, i) => `02${(i + 100).toString(16).padStart(8, '0').padEnd(64, '0')}`)
  const talkerPeers = Array.from({ length: 10 }, (_, i) => `02${(i + 20).toString(16).padStart(8, '0').padEnd(64, '0')}`)
  const talkerTags = talkerPeers.map(p => senderTagFromPeer(p))
  let outCount = 0
  const fwd = new CallForwarder({
    roomTag,
    audioBundleWindowMs: 20,
    bundleAllSubscribers: true,
    maxConcurrentAudioSpeakers: 10,
    sendDatagram: async () => { outCount++ },
  })
  for (const sub of subPeers) {
    fwd.setSubscriptions(sub, talkerTags.slice(0, 4).map(senderTag => ({ senderTag, tracks: [TRACK_AUDIO] })))
  }
  const talkerPkts = talkerTags.map((senderTag, idx) => encodeCallV4({
    roomTag,
    senderTag,
    trackId: TRACK_AUDIO,
    flags: FLAG_ENCRYPTED,
    keyEpoch: epoch,
    seq: idx + 1,
    timestampUs: 20_000,
    payload: new Uint8Array(76).fill(idx),
  })[0])
  // Warmup
  for (let tick = 0; tick < 20; tick++) {
    for (let s = 0; s < 4; s++) await fwd.ingestDatagram(talkerPeers[s], talkerPkts[s], tick * 20)
    await fwd.flushAudioBundles(undefined, tick * 20 + 20)
  }
  const FWD_TICKS = 250 // 5 seconds of 20ms ticks
  t0 = performance.now()
  for (let tick = 0; tick < FWD_TICKS; tick++) {
    const now = (tick + 100) * 20
    for (let s = 0; s < 4; s++) await fwd.ingestDatagram(talkerPeers[s], talkerPkts[s], now)
    await fwd.flushAudioBundles(undefined, now + 20)
  }
  const forwarderTickUs = ((performance.now() - t0) * 1000) / FWD_TICKS
  fwd.clear()

  // 5. CallTopology 64-peer route computation (64 listeners x 10 speakers = 640 routes)
  const peers64 = Array.from({ length: 64 }, (_, i) => `02${(i + 1).toString(16).padStart(8, '0').padEnd(64, '0')}`)
  const tags64 = peers64.map(p => senderTagFromPeer(p))
  const topo64 = new CallTopology(peers64[0])
  for (let i = 0; i < 64; i++) {
    topo64.updateCapability({
      peer: peers64[i],
      direct: true,
      rttMs: 20,
      uplinkKbps: i < 8 ? 50_000 : 4_000,
      mobile: i >= 8,
      background: false,
      maxFanout: i < 8 ? 24 : 0,
    })
  }
  for (let w = 0; w < 5; w++) {
    for (let l = 8; l < 64; l++) {
      for (let s = 8; s < 18; s++) topo64.listenerHelperForSender(peers64[s], tags64[s], peers64[l], 0)
    }
  }
  const TOPO_ROUNDS = 50
  t0 = performance.now()
  for (let r = 0; r < TOPO_ROUNDS; r++) {
    for (let l = 8; l < 64; l++) {
      for (let s = 8; s < 18; s++) topo64.listenerHelperForSender(peers64[s], tags64[s], peers64[l], 0)
    }
  }
  const topo64FullRoundUs = ((performance.now() - t0) * 1000) / TOPO_ROUNDS

  // 6. OriginCommit record(16) + flush + IC4C encode/decode + verify
  const signer = new OriginCommitSigner(alice, roomTag, aliceTag)
  const verifier = new OriginCommitVerifier(roomTag)
  verifier.registerSender(aliceTag, alice.publicKey.slice(1))
  const sampleCt = sealCallV4Frame(key, audHdr, audPlain)
  const COMMIT_ITERS = 100
  for (let w = 0; w < 10; w++) {
    for (let i = 0; i < 16; i++) {
      const h = { ...audHdr, seq: w * 16 + i + 1 }
      signer.record(h, sampleCt)
      verifier.observeFrame(h, sampleCt, alicePeer)
    }
    const bin = encodeOriginCommitBinary(roomTag, signer.flush())
    verifier.verifyCommit(decodeOriginCommitBinary(bin, roomTag))
  }
  t0 = performance.now()
  for (let c = 0; c < COMMIT_ITERS; c++) {
    for (let i = 0; i < 16; i++) {
      const h = { ...audHdr, seq: 10000 + c * 16 + i }
      signer.record(h, sampleCt)
      verifier.observeFrame(h, sampleCt, alicePeer)
    }
    const bin = encodeOriginCommitBinary(roomTag, signer.flush())
    const decoded = decodeOriginCommitBinary(bin, roomTag)
    const verdict = verifier.verifyCommit(decoded)
    if (!verdict.ok || verdict.verified !== 16) throw new Error('commit verify failed')
  }
  const originCommit16Us = ((performance.now() - t0) * 1000) / COMMIT_ITERS

  // 7. Video 5-fragment HD reassembly (2,000 frames = 10,000 fragments)
  const vidRxPkts = Array.from({ length: 2000 }, (_, i) => encodeCallV4({
    roomTag,
    senderTag: aliceTag,
    trackId: TRACK_VIDEO_HIGH,
    flags: FLAG_ENCRYPTED | (i % 30 === 0 ? FLAG_KEYFRAME : 0),
    keyEpoch: epoch,
    seq: i + 1,
    timestampUs: i * 33_333,
    payload: new Uint8Array(5016).fill(i & 0xff),
  }))
  const warmVidRx = new CallV4Receiver(roomTag, true)
  for (let i = 0; i < 100; i++) {
    let f = null
    for (const p of vidRxPkts[i]) f = warmVidRx.receive(p, i * 33)
    if (f) warmVidRx.acceptVerified(f, i * 33)
  }
  const vidRx = new CallV4Receiver(roomTag, true)
  t0 = performance.now()
  for (let i = 0; i < vidRxPkts.length; i++) {
    let f = null
    for (const p of vidRxPkts[i]) f = vidRx.receive(p, i * 33)
    if (!f || !vidRx.acceptVerified(f, i * 33)) throw new Error('vid rx failed')
  }
  const videoReassembly5FragUs = ((performance.now() - t0) * 1000) / vidRxPkts.length

  // 8. Video forwarder ingest (5-fragment HD frame -> NACK cache + 16 subscribers) + NACK repair
  let vidOutCount = 0
  const vidFwd = new CallForwarder({
    roomTag,
    sendDatagram: async () => { vidOutCount++ },
  })
  for (const sub of subPeers) {
    vidFwd.setSubscriptions(sub, [{ senderTag: aliceTag, tracks: [TRACK_VIDEO_HIGH] }])
  }
  for (let i = 0; i < 30; i++) {
    for (const p of vidRxPkts[i]) await vidFwd.ingestDatagram(alicePeer, p, i * 33)
  }
  const VID_FWD_FRAMES = 300
  t0 = performance.now()
  for (let i = 0; i < VID_FWD_FRAMES; i++) {
    const pkts = vidRxPkts[100 + i]
    const now = (100 + i) * 33
    for (const p of pkts) await vidFwd.ingestDatagram(alicePeer, p, now)
  }
  const videoForwarder5Frag16SubUs = ((performance.now() - t0) * 1000) / VID_FWD_FRAMES
  const latestSeq = 100 + VID_FWD_FRAMES
  const latestNow = (100 + VID_FWD_FRAMES - 1) * 33
  const NACK_ITERS = 200
  t0 = performance.now()
  for (let i = 0; i < NACK_ITERS; i++) {
    const sub = subPeers[i % subPeers.length]
    const sent = await vidFwd.handleNack(sub, { senderTag: aliceTag, trackId: TRACK_VIDEO_HIGH, seq: latestSeq, missing: [1, 3] }, latestNow + 20)
    if (sent !== 2) throw new Error(`expected 2 nack repairs, got ${sent}`)
  }
  const videoNack2FragUs = ((performance.now() - t0) * 1000) / NACK_ITERS
  vidFwd.clear()

  return {
    sframe_seal_open_5kb_us: round(sframe5kbUs, 2),
    sframe_seal_open_60b_us: round(sframe60bUs, 2),
    receiver_audio_frame_us: round(receiverAudioUs, 3),
    forwarder_4spk_16sub_tick_us: round(forwarderTickUs, 2),
    topology_64p_560routes_us: round(topo64FullRoundUs, 1),
    origin_commit_16frames_us: round(originCommit16Us, 1),
    video_reassembly_5frag_us: round(videoReassembly5FragUs, 2),
    video_forwarder_5frag_16sub_us: round(videoForwarder5Frag16SubUs, 2),
    video_nack_2frag_us: round(videoNack2FragUs, 2),
    forwarder_out_datagrams_sanity: outCount + vidOutCount,
  }
}

const report = {
  runtime: `node ${process.version}`,
  sim_20p_and_50p_stage: await sim20pInteractiveAnd50pStage(),
  sim_video_production_routing: await simVideoProductionRouting(),
  sim_64p_10_talkers: await sim64p10Talkers(),
  sim_failover: simFailover(),
  micro_us: await microBenchmarks(),
}

console.log('IRIS_CALLS_TS_BENCH', JSON.stringify(report, null, 2))
