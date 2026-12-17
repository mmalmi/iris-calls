//! Live Rust <-> TypeScript interoperability harness for `iris-calls` / `@iris/calls`.
//!
//! Subcommands:
//!   - `generate`: mints fresh random keys, wraps sender key via FIPS ECDH, encrypts 3 IC04
//!     audio frames, packs an IC4B bundle, signs a binary IC4C OriginCommit, computes a
//!     64-peer sharded CallTopology route, and prints JSON to stdout for TypeScript to verify.
//!   - `verify`: reads the same JSON format produced by TypeScript from stdin and verifies
//!     ECDH unwrap, IC4B unpack, SFrame decryption, BIP-340 IC4C OriginCommit signature,
//!     and exact 64-peer sharded CallTopology route equality.
use iris_calls::{
    crypto::{
        decode_origin_commit_binary, derive_media_key, encode_origin_commit_binary, hex_decode,
        hex_encode, open_frame, seal_frame, unwrap_sender_key, wrap_sender_key, OriginCommitSigner,
        OriginCommitVerifier,
    },
    topology::{quantize_rtt_ms, CallTopology, ListenerRouteOptions, PeerCapability, SenderHelperRoute},
    wire::{
        compute_room_tag, decode_v4_bundle, encode_frame, encode_v4_bundle, peek_header,
        sender_tag_from_peer, CallV4Frame, CallV4Header, FLAG_ENCRYPTED, MAX_BUNDLE_V4_BYTES,
        TRACK_AUDIO,
    },
};
use rand::RngCore;
use secp256k1::{Keypair, Secp256k1, SecretKey};
use serde::{Deserialize, Serialize};
use std::io::Read;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InteropPayload {
    room_id: String,
    epoch: u16,
    alice_peer_hex: String,
    alice_x_only_hex: String,
    bob_secret_hex: String,
    bob_peer_hex: String,
    wrapped_for_bob_hex: String,
    expected_plaintexts_hex: Vec<String>,
    ic4b_bundle_hex: String,
    ic4c_commit_hex: String,
    route_sender_peer: String,
    route_listener_peer: String,
    expected_route: SenderHelperRoute,
}

fn build_64p_topology(local_peer: &str) -> (CallTopology, Vec<String>) {
    let peers: Vec<String> = (0..64u32)
        .map(|i| format!("02{:08x}{}", i + 1, "0".repeat(56)))
        .collect();
    let mut topo = CallTopology::new(local_peer.to_string());
    for (i, peer) in peers.iter().enumerate() {
        topo.update_capability(PeerCapability {
            peer: peer.clone(),
            direct: true,
            rtt_ms: quantize_rtt_ms(if i < 10 { 25 } else { 45 }),
            uplink_kbps: if i < 10 { 30_000 - (i as u32) * 1_000 } else { 4_000 },
            mobile: i >= 10,
            background: false,
            max_fanout: if i < 10 { 16 } else { 0 },
            overloaded: i == 0,
        });
    }
    (topo, peers)
}

fn random_keypair(secp: &Secp256k1<secp256k1::All>) -> ([u8; 32], String, [u8; 32]) {
    let mut sk_bytes = [0u8; 32];
    let sk = loop {
        rand::thread_rng().fill_bytes(&mut sk_bytes);
        if let Ok(sk) = SecretKey::from_slice(&sk_bytes) {
            break sk;
        }
    };
    let kp = Keypair::from_secret_key(secp, &sk);
    let peer_hex = hex_encode(&kp.public_key().serialize());
    let (x_only, _) = kp.x_only_public_key();
    (sk_bytes, peer_hex, x_only.serialize())
}

fn run_generate() {
    let secp = Secp256k1::new();
    let (alice_secret, alice_peer_hex, alice_x_only) = random_keypair(&secp);
    let (bob_secret, bob_peer_hex, _) = random_keypair(&secp);

    let room_id = "iris-calls-live-interop-room";
    let room_tag = compute_room_tag(room_id);
    let alice_tag = sender_tag_from_peer(&alice_peer_hex).expect("alice senderTag");
    let epoch = 3u16;
    let mut sender_secret = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut sender_secret);

    let wrapped_for_bob_hex = wrap_sender_key(
        &alice_secret,
        &bob_peer_hex,
        &room_tag,
        epoch,
        &sender_secret,
    )
    .expect("wrap sender key");
    let media_key = derive_media_key(&sender_secret, &room_tag);

    let mut signer = OriginCommitSigner::new(alice_secret, room_tag, alice_tag);
    let mut plaintexts_hex = Vec::new();
    let mut packets = Vec::new();
    for seq in 1u32..=3u32 {
        let plain = format!("rust-to-ts-audio-frame-{seq}").into_bytes();
        let header = CallV4Header {
            room_tag,
            sender_tag: alice_tag,
            track_id: TRACK_AUDIO,
            flags: FLAG_ENCRYPTED,
            key_epoch: epoch,
            seq,
            timestamp_us: u64::from(seq) * 20_000,
        };
        let sealed = seal_frame(&media_key, &header, &plain).expect("seal");
        signer.record(&header, &sealed);
        let pkts = encode_frame(&CallV4Frame {
            header,
            payload: sealed,
        });
        assert_eq!(pkts.len(), 1);
        packets.push(pkts.into_iter().next().unwrap());
        plaintexts_hex.push(hex_encode(&plain));
    }

    let bundles = encode_v4_bundle(&room_tag, &packets, MAX_BUNDLE_V4_BYTES);
    assert_eq!(bundles.len(), 1);
    let commit = signer.flush().expect("flush commit");
    let ic4c = encode_origin_commit_binary(&room_tag, &commit).expect("encode IC4C");

    let (topo, peers) = build_64p_topology(&format!("02{:08x}{}", 64u32, "0".repeat(56)));
    let sender_peer = peers[12].clone();
    let listener_peer = peers[55].clone();
    let expected_route = topo.listener_helper_for_sender(
        &sender_peer,
        sender_tag_from_peer(&sender_peer).unwrap(),
        &listener_peer,
        0,
        ListenerRouteOptions::default(),
    );

    let out = InteropPayload {
        room_id: room_id.to_string(),
        epoch,
        alice_peer_hex,
        alice_x_only_hex: hex_encode(&alice_x_only),
        bob_secret_hex: hex_encode(&bob_secret),
        bob_peer_hex,
        wrapped_for_bob_hex,
        expected_plaintexts_hex: plaintexts_hex,
        ic4b_bundle_hex: hex_encode(&bundles[0]),
        ic4c_commit_hex: hex_encode(&ic4c),
        route_sender_peer: sender_peer,
        route_listener_peer: listener_peer,
        expected_route,
    };
    println!("{}", serde_json::to_string(&out).expect("serialize JSON"));
}

fn run_verify() {
    let mut raw = String::new();
    std::io::stdin().read_to_string(&mut raw).expect("read stdin");
    let input: InteropPayload = serde_json::from_str(&raw).expect("parse interop JSON");

    let room_tag = compute_room_tag(&input.room_id);
    let bob_secret: [u8; 32] = hex_decode(&input.bob_secret_hex)
        .expect("bob secret hex")
        .try_into()
        .expect("32B secret");
    let alice_x_only: [u8; 32] = hex_decode(&input.alice_x_only_hex)
        .expect("alice xonly hex")
        .try_into()
        .expect("32B xonly");
    let alice_tag = sender_tag_from_peer(&input.alice_peer_hex).expect("alice tag");

    let sender_secret = unwrap_sender_key(
        &bob_secret,
        &input.alice_peer_hex,
        &room_tag,
        input.epoch,
        &input.wrapped_for_bob_hex,
    )
    .expect("unwrap TS sender key in Rust");
    let media_key = derive_media_key(&sender_secret, &room_tag);

    let bundle_bytes = hex_decode(&input.ic4b_bundle_hex).expect("ic4b hex");
    let items = decode_v4_bundle(&bundle_bytes, Some(&room_tag)).expect("decode TS IC4B bundle");
    assert_eq!(items.len(), input.expected_plaintexts_hex.len());

    let mut verifier = OriginCommitVerifier::new(room_tag);
    assert!(verifier.register_sender(alice_tag, &alice_x_only));

    for (pkt, expected_hex) in items.iter().zip(input.expected_plaintexts_hex.iter()) {
        let parsed = peek_header(pkt).expect("peek IC04");
        let ciphertext = &pkt[36..];
        let plain = open_frame(&media_key, &parsed.header, ciphertext).expect("open TS IC04 frame");
        assert_eq!(hex_encode(&plain), *expected_hex);
        verifier.observe_frame(&parsed.header, ciphertext);
    }

    let ic4c_bytes = hex_decode(&input.ic4c_commit_hex).expect("ic4c hex");
    let commit =
        decode_origin_commit_binary(&ic4c_bytes, Some(&room_tag)).expect("decode TS IC4C commit");
    let verdict = verifier.verify_commit(&commit);
    assert!(
        verdict.ok
            && !verdict.invalid_signature
            && verdict.forged == 0
            && verdict.verified == items.len(),
        "unexpected origin commit verdict: {verdict:?}"
    );

    let (topo, _) = build_64p_topology(&format!("02{:08x}{}", 64u32, "0".repeat(56)));
    let route = topo.listener_helper_for_sender(
        &input.route_sender_peer,
        sender_tag_from_peer(&input.route_sender_peer).unwrap(),
        &input.route_listener_peer,
        0,
        ListenerRouteOptions::default(),
    );
    assert_eq!(route, input.expected_route);
    println!("RUST_VERIFIED_TS_OK");
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("generate") => run_generate(),
        Some("verify") => run_verify(),
        other => {
            eprintln!("Usage: interop_cli <generate|verify> (got {other:?})");
            std::process::exit(2);
        }
    }
}
