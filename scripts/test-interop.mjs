import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { generateIdentity } from '../ts/node_modules/@fips/core/dist/index.js'
import {
  CallTopology,
  FLAG_ENCRYPTED,
  OriginCommitSigner,
  OriginCommitVerifier,
  TRACK_AUDIO,
  computeRoomTag,
  decodeCallV4Bundle,
  decodeOriginCommitBinary,
  deriveMediaKey,
  encodeCallV4,
  encodeCallV4Bundle,
  encodeOriginCommitBinary,
  openCallV4Frame,
  peekCallV4Header,
  quantizeRttMs,
  sealCallV4Frame,
  senderTagFromPeer,
  unwrapSenderKey,
  wrapSenderKey,
} from '../ts/dist/index.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const rootDir = path.resolve(__dirname, '..')
const fromHex = hex => new Uint8Array(Buffer.from(hex, 'hex'))
const toHex = bytes => Buffer.from(bytes).toString('hex')

function build64pTopology(localPeer) {
  const peers = Array.from({ length: 64 }, (_, i) => `02${(i + 1).toString(16).padStart(8, '0').padEnd(64, '0')}`)
  const topo = new CallTopology(localPeer)
  for (let i = 0; i < peers.length; i++) {
    topo.updateCapability({
      peer: peers[i],
      direct: true,
      rttMs: quantizeRttMs(i < 10 ? 25 : 45),
      uplinkKbps: i < 10 ? 30_000 - i * 1_000 : 4_000,
      mobile: i >= 10,
      background: false,
      maxFanout: i < 10 ? 16 : 0,
      overloaded: i === 0,
    })
  }
  return { topo, peers }
}

function runRustExample(subcommand, input) {
  const res = spawnSync('cargo', ['run', '--quiet', '--example', 'interop_cli', '--', subcommand], {
    cwd: rootDir,
    input,
    encoding: 'utf8',
  })
  if (res.status !== 0) {
    throw new Error(`interop_cli ${subcommand} failed (${res.status}):\n${res.stderr}\n${res.stdout}`)
  }
  return res.stdout.trim()
}

// === Direction 1: Fresh TypeScript keys/frames/IC4B/IC4C/topology -> Verified by Rust ===
const [alice, bob] = await Promise.all([generateIdentity(), generateIdentity()])
const alicePeerHex = toHex(alice.publicKey)
const bobPeerHex = toHex(bob.publicKey)
const aliceTag = senderTagFromPeer(alicePeerHex)
const roomId = 'iris-calls-live-interop-room'
const roomTag = computeRoomTag(roomId)
const epoch = 5
const senderSecret = new Uint8Array(randomBytes(32))
const wrappedForBobHex = wrapSenderKey(alice.secretKey, bobPeerHex, roomTag, epoch, senderSecret)
const mediaKey = deriveMediaKey(senderSecret, roomTag)

const signer = new OriginCommitSigner(alice, roomTag, aliceTag)
const plaintexts = []
const packets = []
for (let seq = 1; seq <= 3; seq++) {
  const plain = new TextEncoder().encode(`ts-to-rust-audio-frame-${seq}`)
  const header = {
    roomTag,
    senderTag: aliceTag,
    trackId: TRACK_AUDIO,
    flags: FLAG_ENCRYPTED,
    keyEpoch: epoch,
    seq,
    timestampUs: seq * 20_000,
  }
  const sealed = sealCallV4Frame(mediaKey, header, plain)
  signer.record(header, sealed)
  const pkts = encodeCallV4({ ...header, payload: sealed })
  assert.equal(pkts.length, 1)
  packets.push(pkts[0])
  plaintexts.push(toHex(plain))
}
const bundles = encodeCallV4Bundle(roomTag, packets, 1180)
assert.equal(bundles.length, 1)
const commit = signer.flush()
assert.ok(commit)
const ic4c = encodeOriginCommitBinary(roomTag, commit)
assert.ok(ic4c)

const { topo, peers } = build64pTopology(`02${(64).toString(16).padStart(8, '0').padEnd(64, '0')}`)
const routeSenderPeer = peers[15]
const routeListenerPeer = peers[58]
const expectedRoute = topo.listenerHelperForSender(routeSenderPeer, senderTagFromPeer(routeSenderPeer), routeListenerPeer, 0)

const tsPayload = JSON.stringify({
  roomId,
  epoch,
  alicePeerHex,
  aliceXOnlyHex: alicePeerHex.slice(2),
  bobSecretHex: toHex(bob.secretKey),
  bobPeerHex,
  wrappedForBobHex,
  expectedPlaintextsHex: plaintexts,
  ic4bBundleHex: toHex(bundles[0]),
  ic4cCommitHex: toHex(ic4c),
  routeSenderPeer,
  routeListenerPeer,
  expectedRoute,
})
const rustVerifyOut = runRustExample('verify', tsPayload)
assert.equal(rustVerifyOut, 'RUST_VERIFIED_TS_OK')

// === Direction 2: Fresh Rust keys/frames/IC4B/IC4C/topology -> Verified by TypeScript ===
const rustRaw = runRustExample('generate')
const rustData = JSON.parse(rustRaw)
const rustRoomTag = computeRoomTag(rustData.roomId)
const rustAliceTag = senderTagFromPeer(rustData.alicePeerHex)
const unwrappedSecret = unwrapSenderKey(
  fromHex(rustData.bobSecretHex),
  rustData.alicePeerHex,
  rustRoomTag,
  rustData.epoch,
  rustData.wrappedForBobHex,
)
assert.ok(unwrappedSecret, 'TS failed to unwrap Rust sender key')
const rustMediaKey = deriveMediaKey(unwrappedSecret, rustRoomTag)

const unpackedItems = decodeCallV4Bundle(fromHex(rustData.ic4bBundleHex), rustRoomTag)
assert.ok(unpackedItems && unpackedItems.length === rustData.expectedPlaintextsHex.length)
const verifier = new OriginCommitVerifier(rustRoomTag)
verifier.registerSender(rustAliceTag, fromHex(rustData.aliceXOnlyHex))

for (let i = 0; i < unpackedItems.length; i++) {
  const pkt = unpackedItems[i]
  const hdr = peekCallV4Header(pkt)
  assert.ok(hdr)
  const ciphertext = pkt.subarray(36)
  const plain = openCallV4Frame(rustMediaKey, hdr, ciphertext)
  assert.ok(plain, `TS failed to decrypt Rust IC04 frame ${i}`)
  assert.equal(toHex(plain), rustData.expectedPlaintextsHex[i])
  verifier.observeFrame(hdr, ciphertext)
}

const rustCommit = decodeOriginCommitBinary(fromHex(rustData.ic4cCommitHex), rustRoomTag)
assert.ok(rustCommit, 'TS failed to decode Rust IC4C commit')
const verdict = verifier.verifyCommit(rustCommit)
assert.equal(verdict.ok, true)
assert.equal(verdict.forged, 0)
assert.equal(verdict.verified, unpackedItems.length)

const tsRoute = topo.listenerHelperForSender(
  rustData.routeSenderPeer,
  senderTagFromPeer(rustData.routeSenderPeer),
  rustData.routeListenerPeer,
  0,
)
assert.deepEqual(tsRoute, rustData.expectedRoute)

console.log('INTEROP_GATE_PASS: live Rust <-> TypeScript ECDH, SFrame, IC04, IC4B, IC4C, and 64p sharding verified bidirectionally')
