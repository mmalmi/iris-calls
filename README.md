# iris-calls

Shared pure-P2P **Iris Call Protocol v4 (`IC04` / `IC4B` / `IC4C`)** implementation in **Rust** (`iris-calls`) and **TypeScript** (`@iris/calls`), verified bit-for-bit against shared cross-language conformance vectors (`test-vectors/vectors.json`).

Used across `iris-meet`, `iris-chat`, `iris-chat-rs` (iOS/Android/macOS/Linux/Windows), and `iris-games` (web + native).

## What's Inside

- **`rust/` (`iris-calls` crate):** Transport-agnostic, pure-Rust SFrame ChaCha20-Poly1305 E2EE, parity-independent FIPS ECDH sender-key wrapping & epoch rotation, BIP-340 Schnorr `OriginCommit` + compact binary `IC4C`, `IC04` fragmentation/reassembly + `IC4B` cross-speaker audio bundling, listener-sharded `CallTopology` (up to 64 peers, 4–8 desktop helpers, fast `1..n` silent-helper failover, 0-helper degraded cap), blind `CallForwarder` with audio AQM & overload hysteresis, receiver-driven `ActiveAudioSelector` + `ReceiverLayerGuard`, and a sans-IO `GroupCallSession`.
- **`ts/` (`@iris/calls` package):** Identical TypeScript implementation plus legacy `IC03`, quality ladders, `AudioWorklet`, and pinned libopus WASM codec.
- **`test-vectors/vectors.json`:** Canonical cross-language parity vectors verified by both `cargo test` and `pnpm --dir ts test`.

## Checks

```bash
cargo test
pnpm --dir ts install --frozen-lockfile && pnpm --dir ts test
```
