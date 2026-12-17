# Iris Calls

- Keep `rust/` (`iris-calls`), `ts/` (`@iris/calls`), and `test-vectors/vectors.json` strictly bit-for-bit interoperable.
- Any wire format (`IC04`/`IC4B`/`IC4C`), crypto (SFrame/ECDH/Schnorr), HRW topology, RTT/energy quantization, or subscription change MUST update both `rust/` and `ts/` plus `test-vectors/vectors.json`, and pass both `cargo test` and `pnpm --dir ts test`.
- Keep `rust/` pure transport-agnostic Rust (no FIPS runtime, no WebRTC/audio I/O, no `ring` C/ASM dependency) so it compiles cleanly across desktop, mobile, and WASM consumers.
