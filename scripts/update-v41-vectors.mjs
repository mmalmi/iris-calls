import { readFileSync, writeFileSync } from 'node:fs'
import {
  CallTopology,
  FLAG_ENCRYPTED,
  TRACK_AUDIO,
  computeRoomTag,
  encodeCallV4,
  encodeCallV4Bundle,
  encodeOriginCommitBinary,
  quantizeEnergyByte,
  quantizeRttMs,
  sealCallV4Frame,
  senderTagFromPeer,
} from '../ts/dist/index.js'

const fromHex = hex => new Uint8Array(Buffer.from(hex, 'hex'))
const toHex = bytes => Buffer.from(bytes).toString('hex')

const vectorsPath = new URL('../test-vectors/vectors.json', import.meta.url)
const vectors = JSON.parse(readFileSync(vectorsPath, 'utf8'))

const roomTag = computeRoomTag(vectors.roomId)
const mediaKey = fromHex(vectors.mediaKeyHex)

// 1. IC4B bundle of 3 encrypted IC04 audio frames from 3 speakers
const speakers = [vectors.alicePeerHex, vectors.bobPeerHex, vectors.carolPeerHex]
const audioPackets = speakers.map((peer, idx) => {
  const header = {
    roomTag,
    senderTag: senderTagFromPeer(peer),
    trackId: TRACK_AUDIO,
    flags: FLAG_ENCRYPTED,
    keyEpoch: vectors.epoch,
    seq: 100 + idx,
    timestampUs: (100 + idx) * 20_000,
  }
  const plain = new Uint8Array(24).fill(0x20 + idx)
  const sealed = sealCallV4Frame(mediaKey, header, plain)
  return encodeCallV4({ ...header, payload: sealed })[0]
})
const bundles = encodeCallV4Bundle(roomTag, audioPackets, 1180)
if (bundles.length !== 1) throw new Error(`Expected 1 IC4B bundle, got ${bundles.length}`)

// 2. IC4C compact binary encoding of the canonical OriginCommit
const ic4c = encodeOriginCommitBinary(roomTag, vectors.originCommit)
if (!ic4c) throw new Error('Failed to encode IC4C')

// 3. Shared RTT and audio energy quantization parity cases
const quantizeRttCases = [0, 20, 40, 41, 70, 100, 101, 150, 220, 221, 500].map(rtt => [rtt, quantizeRttMs(rtt)])
const quantizeEnergyCases = [0, 0.0004, 0.001, 0.01, 0.05, 0.1, 0.5, 1.0].map(rms => [rms, quantizeEnergyByte(rms)])

// 4. 64-peer sharded CallTopology with 10 desktop helpers (helper 0 overloaded) + 54 mobile leaves
const peers64 = Array.from({ length: 64 }, (_, i) => `02${(i + 1).toString(16).padStart(8, '0').padEnd(64, '0')}`)
const topo64 = new CallTopology(peers64[63])
const caps64 = peers64.map((peer, i) => ({
  peer,
  direct: true,
  rttMs: quantizeRttMs(i < 10 ? 25 : 45),
  uplinkKbps: i < 10 ? 30_000 - i * 1_000 : 4_000,
  mobile: i >= 10,
  background: false,
  maxFanout: i < 10 ? 16 : 0,
  overloaded: i === 0,
}))
for (const cap of caps64) topo64.updateCapability(cap)

const senderChecks = [10, 11, 25].map(idx => ({
  senderPeer: peers64[idx],
  senderTag: senderTagFromPeer(peers64[idx]),
  uploadHelpers: topo64.senderUploadHelpers(peers64[idx], senderTagFromPeer(peers64[idx]), 0),
}))

const listenerChecks = [
  [10, 50],
  [10, 51],
  [11, 63],
  [25, 30],
  [10, senderChecks[0].uploadHelpers[0] ? peers64.indexOf(senderChecks[0].uploadHelpers[0]) : 1],
].map(([sIdx, lIdx]) => {
  const senderPeer = peers64[sIdx]
  const senderTag = senderTagFromPeer(senderPeer)
  const listenerPeer = peers64[lIdx]
  return {
    senderPeer,
    senderTag,
    listenerPeer,
    route: topo64.listenerHelperForSender(senderPeer, senderTag, listenerPeer, 0),
  }
})

vectors.v41 = {
  ic4bInputPacketsHex: audioPackets.map(p => toHex(p)),
  ic4bBundleHex: toHex(bundles[0]),
  ic4cCommitHex: toHex(ic4c),
  quantizeRttCases,
  quantizeEnergyCases,
  sharding64: {
    localPeer: peers64[63],
    caps: caps64,
    eligibleHelpers: topo64.eligibleHelpers(0),
    recommendedPoolSize: topo64.recommendedHelperPoolSize(),
    health: topo64.topologyHealth(0),
    senderChecks,
    listenerChecks,
  },
}

writeFileSync(vectorsPath, JSON.stringify(vectors, null, 2) + '\n')
console.log('Updated test-vectors/vectors.json with v4.1 parity vectors')
