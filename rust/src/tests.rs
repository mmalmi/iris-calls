use super::{
    crypto::{
        decode_origin_commit_binary, derive_media_key, encode_origin_commit_binary, hex_decode,
        hex_encode, is_origin_commit_packet, open_frame, seal_frame, unwrap_sender_key,
        wrap_sender_key, OriginCommitMessage, OriginCommitSigner, OriginCommitVerifier,
        SenderKeyRing,
    },
    forwarder::{CallForwarder, ForwarderSubscriptionEntry},
    subscriptions::{
        aggregate_publisher_demand, compute_viewport_subscriptions, quantize_energy_byte,
        PeerSubscription, ReceiverLayerGuard, VideoLayer, ViewportPeer,
    },
    topology::{
        quantize_rtt_ms, CallHealthMode, CallTopology, ListenerRouteOptions, PeerCapability,
        SenderHelperRoute,
    },
    wire::{
        build_aad, compute_room_tag, decode_v4_bundle, encode_frame, encode_v4_bundle,
        is_v4_bundle, sender_tag_from_peer, CallV4Frame, CallV4Header, CallV4Nack, CallV4Receiver,
        FLAG_DISCARDABLE, FLAG_ENCRYPTED, FLAG_KEYFRAME, MAX_BUNDLE_V4_BYTES, TRACK_AUDIO,
        TRACK_VIDEO_HIGH,
    },
};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VectorHeader {
    sender_tag: u32,
    track_id: u8,
    flags: u8,
    key_epoch: u16,
    seq: u32,
    timestamp_us: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VectorTopology {
    peers: Vec<PeerCapability>,
    eligible_helpers: Vec<String>,
    route_alice: SenderHelperRoute,
    route_mobile: SenderHelperRoute,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VectorHealth {
    mode: CallHealthMode,
    total_peers: usize,
    eligible_helpers: usize,
    overloaded_helpers: usize,
    recommended_audio_cap: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VectorSenderCheck {
    sender_peer: String,
    sender_tag: u32,
    upload_helpers: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VectorListenerCheck {
    sender_peer: String,
    sender_tag: u32,
    listener_peer: String,
    route: SenderHelperRoute,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VectorSharding64 {
    local_peer: String,
    caps: Vec<PeerCapability>,
    eligible_helpers: Vec<String>,
    recommended_pool_size: usize,
    health: VectorHealth,
    sender_checks: Vec<VectorSenderCheck>,
    listener_checks: Vec<VectorListenerCheck>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VectorV41 {
    ic4b_input_packets_hex: Vec<String>,
    ic4b_bundle_hex: String,
    ic4c_commit_hex: String,
    quantize_rtt_cases: Vec<(u32, u32)>,
    quantize_energy_cases: Vec<(f32, u8)>,
    sharding64: VectorSharding64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConformanceVectors {
    room_id: String,
    room_tag_hex: String,
    alice_secret_hex: String,
    alice_peer_hex: String,
    alice_x_only_hex: String,
    alice_sender_tag: u32,
    bob_secret_hex: String,
    bob_peer_hex: String,
    carol_secret_hex: String,
    carol_peer_hex: String,
    sender_secret_hex: String,
    epoch: u16,
    media_key_hex: String,
    header: VectorHeader,
    aad_hex: String,
    plaintext_hex: String,
    ciphertext_hex: String,
    packets_hex: Vec<String>,
    wrapped_for_bob_hex: String,
    wrapped_for_carol_hex: String,
    origin_commit: OriginCommitMessage,
    topology: VectorTopology,
    v41: VectorV41,
}

fn fixed_32(hex: &str) -> [u8; 32] {
    hex_decode(hex).unwrap().try_into().unwrap()
}

#[test]
fn matches_typescript_ic04_conformance_vectors_bit_for_bit() {
    let raw = include_str!("../../test-vectors/vectors.json");
    let v: ConformanceVectors = serde_json::from_str(raw).expect("valid vectors.json");

    // 1. Room tag & sender tag parity.
    let room_tag = compute_room_tag(&v.room_id);
    assert_eq!(hex_encode(&room_tag), v.room_tag_hex);
    assert_eq!(
        sender_tag_from_peer(&v.alice_peer_hex),
        Some(v.alice_sender_tag)
    );

    // 2. HKDF-SHA256 media key derivation parity.
    let sender_secret = fixed_32(&v.sender_secret_hex);
    let media_key = derive_media_key(&sender_secret, &room_tag);
    assert_eq!(hex_encode(&media_key), v.media_key_hex);

    // 3. AAD, ChaCha20-Poly1305 SFrame seal/open, and multi-fragment IC04 packet parity.
    let header = CallV4Header {
        room_tag,
        sender_tag: v.header.sender_tag,
        track_id: v.header.track_id,
        flags: v.header.flags,
        key_epoch: v.header.key_epoch,
        seq: v.header.seq,
        timestamp_us: v.header.timestamp_us,
    };
    assert_eq!(hex_encode(&build_aad(&header)), v.aad_hex);

    let plaintext = hex_decode(&v.plaintext_hex).unwrap();
    let ciphertext = seal_frame(&media_key, &header, &plaintext).expect("seal");
    assert_eq!(hex_encode(&ciphertext), v.ciphertext_hex);

    let packets = encode_frame(&CallV4Frame {
        header,
        payload: ciphertext.clone(),
    });
    let encoded_hex: Vec<String> = packets.iter().map(|p| hex_encode(p)).collect();
    assert_eq!(encoded_hex, v.packets_hex);

    // Reassemble out-of-order from TypeScript packets and decrypt.
    let mut receiver = CallV4Receiver::new(room_tag);
    let now = Instant::now();
    let mut assembled = None;
    for pkt_hex in v.packets_hex.iter().rev() {
        let pkt = hex_decode(pkt_hex).unwrap();
        if let Some(frame) = receiver.receive(&pkt, now) {
            assembled = Some(frame);
        }
    }
    let frame = assembled.expect("reassembled TS IC04 frame");
    assert_eq!(frame.header, header);
    assert_eq!(
        open_frame(&media_key, &frame.header, &frame.payload),
        Some(plaintext.clone())
    );

    // Tampering with any AAD field (e.g. seq or track_id) must fail authentication.
    let mut bad_header = header;
    bad_header.seq += 1;
    assert!(open_frame(&media_key, &bad_header, &ciphertext).is_none());

    // 4. Parity-independent ECDH wrap/unwrap (Alice is 03-parity, Bob & Carol are 02-parity).
    let alice_secret = fixed_32(&v.alice_secret_hex);
    let bob_secret = fixed_32(&v.bob_secret_hex);
    let carol_secret = fixed_32(&v.carol_secret_hex);

    let wrapped_bob = wrap_sender_key(
        &alice_secret,
        &v.bob_peer_hex,
        &room_tag,
        v.epoch,
        &sender_secret,
    )
    .expect("wrap for Bob");
    assert_eq!(wrapped_bob, v.wrapped_for_bob_hex);
    assert_eq!(
        unwrap_sender_key(
            &bob_secret,
            &v.alice_peer_hex,
            &room_tag,
            v.epoch,
            &v.wrapped_for_bob_hex
        ),
        Some(sender_secret)
    );
    // Directional wrap binding prevents reflection back to the sender and rejects epoch 0.
    assert!(unwrap_sender_key(
        &alice_secret,
        &v.bob_peer_hex,
        &room_tag,
        v.epoch,
        &v.wrapped_for_bob_hex
    )
    .is_none());
    assert!(
        wrap_sender_key(&alice_secret, &v.bob_peer_hex, &room_tag, 0, &sender_secret).is_none()
    );

    let wrapped_carol = wrap_sender_key(
        &alice_secret,
        &v.carol_peer_hex,
        &room_tag,
        v.epoch,
        &sender_secret,
    )
    .expect("wrap for Carol");
    assert_eq!(wrapped_carol, v.wrapped_for_carol_hex);
    assert_eq!(
        unwrap_sender_key(
            &carol_secret,
            &v.alice_peer_hex,
            &room_tag,
            v.epoch,
            &v.wrapped_for_carol_hex
        ),
        Some(sender_secret)
    );

    // 5. Verify TypeScript's BIP-340 Schnorr OriginCommitMessage in Rust!
    let mut verifier = OriginCommitVerifier::new(room_tag);
    assert!(verifier.register_sender(v.alice_sender_tag, &fixed_32(&v.alice_x_only_hex)));
    verifier.observe_frame(&header, &ciphertext);
    let res = verifier.verify_commit(&v.origin_commit);
    assert!(res.ok && !res.invalid_signature && res.verified == 1 && res.forged == 0);

    // And Rust-signed commit verifies cleanly too!
    let mut rust_signer = OriginCommitSigner::new(alice_secret, room_tag, v.alice_sender_tag);
    rust_signer.record(&header, &ciphertext);
    let rust_commit = rust_signer.flush().expect("rust commit");
    verifier.observe_frame(&header, &ciphertext);
    let res2 = verifier.verify_commit(&rust_commit);
    assert!(res2.ok && !res2.invalid_signature && res2.verified == 1 && res2.forged == 0);

    // 6. Verify bit-for-bit Rendezvous HRW topology consensus with TypeScript!
    let mut topo = CallTopology::new(v.alice_peer_hex.clone());
    for cap in &v.topology.peers {
        topo.update_capability(cap.clone());
    }
    assert_eq!(topo.eligible_helpers(0), v.topology.eligible_helpers);
    assert_eq!(
        topo.route_for_sender(&v.alice_peer_hex, v.alice_sender_tag, 0),
        v.topology.route_alice
    );
    let mobile_peer = &v.topology.peers[4].peer;
    assert_eq!(
        topo.route_for_sender(mobile_peer, sender_tag_from_peer(mobile_peer).unwrap(), 0),
        v.topology.route_mobile
    );

    // 7. v4.1 cross-language parity: IC4B bundle, IC4C binary commit, RTT/energy quantization, and 64-peer sharding!
    let input_pkts: Vec<Vec<u8>> = v
        .v41
        .ic4b_input_packets_hex
        .iter()
        .map(|h| hex_decode(h).unwrap())
        .collect();
    let rust_bundles = encode_v4_bundle(&room_tag, &input_pkts, MAX_BUNDLE_V4_BYTES);
    assert_eq!(rust_bundles.len(), 1);
    assert!(is_v4_bundle(&rust_bundles[0]));
    assert_eq!(hex_encode(&rust_bundles[0]), v.v41.ic4b_bundle_hex);
    let unpacked = decode_v4_bundle(&rust_bundles[0], Some(&room_tag)).expect("decode IC4B");
    assert_eq!(unpacked.len(), input_pkts.len());
    for (got, want) in unpacked.iter().zip(input_pkts.iter()) {
        assert_eq!(*got, want.as_slice());
    }

    let rust_ic4c =
        encode_origin_commit_binary(&room_tag, &v.origin_commit).expect("encode IC4C");
    assert!(is_origin_commit_packet(&rust_ic4c));
    assert_eq!(hex_encode(&rust_ic4c), v.v41.ic4c_commit_hex);
    assert_eq!(
        decode_origin_commit_binary(&rust_ic4c, Some(&room_tag)).expect("decode IC4C"),
        v.origin_commit
    );

    for &(rtt, expected) in &v.v41.quantize_rtt_cases {
        assert_eq!(quantize_rtt_ms(rtt), expected, "quantize_rtt_ms({rtt})");
    }
    for &(rms, expected) in &v.v41.quantize_energy_cases {
        assert_eq!(
            quantize_energy_byte(rms),
            expected,
            "quantize_energy_byte({rms})"
        );
    }

    let mut topo64 = CallTopology::new(v.v41.sharding64.local_peer.clone());
    for cap in &v.v41.sharding64.caps {
        topo64.update_capability(cap.clone());
    }
    assert_eq!(topo64.eligible_helpers(0), v.v41.sharding64.eligible_helpers);
    assert_eq!(
        topo64.recommended_helper_pool_size(64, 8),
        v.v41.sharding64.recommended_pool_size
    );
    let health = topo64.topology_health(0, 12);
    assert_eq!(health.mode, v.v41.sharding64.health.mode);
    assert_eq!(health.total_peers, v.v41.sharding64.health.total_peers);
    assert_eq!(
        health.eligible_helpers,
        v.v41.sharding64.health.eligible_helpers
    );
    assert_eq!(
        health.overloaded_helpers,
        v.v41.sharding64.health.overloaded_helpers
    );
    assert_eq!(
        health.recommended_audio_cap,
        v.v41.sharding64.health.recommended_audio_cap
    );
    let opts = ListenerRouteOptions::default();
    for check in &v.v41.sharding64.sender_checks {
        assert_eq!(
            topo64.sender_upload_helpers(&check.sender_peer, check.sender_tag, 0, opts),
            check.upload_helpers
        );
    }
    for check in &v.v41.sharding64.listener_checks {
        assert_eq!(
            topo64.listener_helper_for_sender(
                &check.sender_peer,
                check.sender_tag,
                &check.listener_peer,
                0,
                opts
            ),
            check.route
        );
    }
}

#[test]
fn blind_forwarder_enforces_e2ee_epoch_revocation_nack_cache_aqm_and_forgery_detection() {
    let room_tag = compute_room_tag("rust-blind-sfu-test");
    let alice_secret = [0x11u8; 32];
    let secp = secp256k1::Secp256k1::new();
    let alice_kp = secp256k1::Keypair::from_seckey_slice(&secp, &alice_secret).unwrap();
    let (alice_xonly, _) = alice_kp.x_only_public_key();
    let alice_peer = hex_encode(&alice_kp.public_key().serialize());
    let alice_tag = sender_tag_from_peer(&alice_peer).unwrap();

    let mut alice_ring = SenderKeyRing::new(room_tag);
    let (epoch1, secret1) = alice_ring.rotate_local_epoch();
    let mut bob_ring = SenderKeyRing::new(room_tag);
    let mut carol_ring = SenderKeyRing::new(room_tag);
    let now = Instant::now();
    bob_ring.install_remote_key(alice_tag, epoch1, &secret1, now);
    carol_ring.install_remote_key(alice_tag, epoch1, &secret1, now);

    // Blind forwarder has ZERO keys.
    let mut sfu = CallForwarder::new(room_tag);
    let c1 = sfu.set_subscriptions(
        "bob",
        &[ForwarderSubscriptionEntry {
            sender_tag: alice_tag,
            tracks: vec![TRACK_AUDIO, TRACK_VIDEO_HIGH],
        }],
    );
    assert_eq!(c1, vec![(alice_tag, vec![TRACK_AUDIO, TRACK_VIDEO_HIGH])]);
    let c2 = sfu.set_subscriptions(
        "carol",
        &[ForwarderSubscriptionEntry {
            sender_tag: alice_tag,
            tracks: vec![TRACK_VIDEO_HIGH],
        }],
    );
    assert!(
        c2.is_empty(),
        "second subscriber to same layer must NOT duplicate upstream demand"
    );

    let secret_payload = vec![0x42u8; 2500];
    let h1 = CallV4Header {
        room_tag,
        sender_tag: alice_tag,
        track_id: TRACK_VIDEO_HIGH,
        flags: FLAG_KEYFRAME | FLAG_ENCRYPTED,
        key_epoch: epoch1,
        seq: 1,
        timestamp_us: 33_333,
    };
    let ct1 = seal_frame(alice_ring.local_media_key().unwrap(), &h1, &secret_payload).unwrap();
    let pkts = encode_frame(&CallV4Frame {
        header: h1,
        payload: ct1.clone(),
    });
    assert_eq!(pkts.len(), 3);

    // Publisher uploads ONCE; SFU fans out to Bob and Carol.
    let mut bob_rx = CallV4Receiver::new(room_tag);
    let mut carol_rx = CallV4Receiver::new(room_tag);
    for (idx, pkt) in pkts.iter().enumerate() {
        let decisions = sfu.ingest_datagram(&alice_peer, pkt, now, |_| 0);
        assert_eq!(decisions.len(), 2);
        for d in decisions {
            if d.dst == "bob" {
                // Drop fragment 1 to test local SFU NACK cache repair!
                if idx != 1 {
                    assert!(bob_rx.receive(&d.packet, now).is_none());
                }
            } else if d.dst == "carol" {
                let _ = carol_rx.receive(&d.packet, now);
            }
        }
    }
    // Bob requests NACK after 45ms and recovers directly from SFU cache without touching Alice.
    let nacks = bob_rx.missing_nacks(now + Duration::from_millis(45));
    assert_eq!(
        nacks,
        vec![CallV4Nack {
            sender_tag: alice_tag,
            track_id: TRACK_VIDEO_HIGH,
            seq: 1,
            missing: vec![1]
        }]
    );
    let repaired = sfu.resolve_nack("bob", &nacks[0], now + Duration::from_millis(45));
    assert_eq!(repaired.len(), 1);
    let bob_frame = bob_rx
        .receive(&repaired[0], now + Duration::from_millis(50))
        .expect("recovered");
    assert_eq!(
        open_frame(
            &bob_ring.remote_media_key(alice_tag, epoch1, now).unwrap(),
            &bob_frame.header,
            &bob_frame.payload
        ),
        Some(secret_payload.clone())
    );
    assert_eq!(sfu.stats().nacks_served_locally, 1);

    // Keyframe storm coalescing: 2nd request within 500ms is suppressed.
    assert!(sfu.should_forward_keyframe(alice_tag, TRACK_VIDEO_HIGH, now));
    assert!(!sfu.should_forward_keyframe(
        alice_tag,
        TRACK_VIDEO_HIGH,
        now + Duration::from_millis(200)
    ));
    assert!(sfu.should_forward_keyframe(
        alice_tag,
        TRACK_VIDEO_HIGH,
        now + Duration::from_millis(600)
    ));

    // AQM: discardable temporal enhancement frames drop first when a subscriber queue hits 60% (>=76), while audio & keyframes pass.
    let disc_hdr = CallV4Header {
        flags: FLAG_DISCARDABLE | FLAG_ENCRYPTED,
        seq: 2,
        ..h1
    };
    let disc_pkt = &encode_frame(&CallV4Frame {
        header: disc_hdr,
        payload: vec![9; 200],
    })[0];
    let aqm_decisions = sfu.ingest_datagram(&alice_peer, disc_pkt, now, |dst| {
        if dst == "carol" {
            80
        } else {
            0
        }
    });
    assert_eq!(aqm_decisions.len(), 1);
    assert_eq!(aqm_decisions[0].dst, "bob");
    assert_eq!(sfu.stats().dropped_discardable, 1);

    // Epoch revocation: Carol leaves, Alice rotates epoch and wraps ONLY for Bob.
    let (epoch2, secret2) = alice_ring.rotate_local_epoch();
    bob_ring.install_remote_key(alice_tag, epoch2, &secret2, now);
    let h2 = CallV4Header {
        key_epoch: epoch2,
        seq: 3,
        ..h1
    };
    let ct2 = seal_frame(
        alice_ring.local_media_key().unwrap(),
        &h2,
        b"AFTER-CAROL-LEFT",
    )
    .unwrap();
    assert_eq!(
        open_frame(
            &bob_ring.remote_media_key(alice_tag, epoch2, now).unwrap(),
            &h2,
            &ct2
        ),
        Some(b"AFTER-CAROL-LEFT".to_vec())
    );
    assert!(carol_ring
        .remote_media_key(alice_tag, epoch2, now)
        .is_none());
    assert!(open_frame(
        &carol_ring.remote_media_key(alice_tag, epoch1, now).unwrap(),
        &h2,
        &ct2
    )
    .is_none());

    // Forgery detection: key-holding forwarder injects fake ciphertext for seq 3; Alice's real Schnorr commit catches it!
    let mut signer = OriginCommitSigner::new(alice_secret, room_tag, alice_tag);
    signer.record(&h2, &ct2);
    let real_commit = signer.flush().unwrap();
    let forged_ct = seal_frame(
        alice_ring.local_media_key().unwrap(),
        &h2,
        b"FORGED-BY-HELPER",
    )
    .unwrap();
    let mut verifier = OriginCommitVerifier::new(room_tag);
    verifier.register_sender(alice_tag, &alice_xonly.serialize());
    verifier.observe_frame(&h2, &forged_ct);
    let verdict = verifier.verify_commit(&real_commit);
    assert!(
        !verdict.ok && !verdict.invalid_signature && verdict.forged == 1 && verdict.verified == 0
    );
}

#[test]
fn viewport_subscriptions_demand_and_receiver_layer_guard_isolate_viewers() {
    let peers: Vec<ViewportPeer> = (0..6)
        .map(|i| ViewportPeer {
            peer: format!("peer-{i}"),
            video_enabled: true,
            screen_sharing: false,
        })
        .collect();
    let subs = compute_viewport_subscriptions(&peers, Some("peer-2"), 4, &BTreeSet::new(), None);
    assert_eq!(subs["peer-2"].video, VideoLayer::High);
    assert_eq!(
        subs.values()
            .filter(|s| s.video != VideoLayer::None)
            .count(),
        4
    );
    assert!(subs.values().all(|s| s.audio));

    let demand = aggregate_publisher_demand(&BTreeMap::from([
        (
            "bob".into(),
            PeerSubscription {
                audio: true,
                video: VideoLayer::Low,
                screen: false,
            },
        ),
        (
            "carol".into(),
            PeerSubscription {
                audio: true,
                video: VideoLayer::High,
                screen: false,
            },
        ),
    ]));
    assert!(demand.want_low && demand.want_high && !demand.want_screen);

    let mut guard = ReceiverLayerGuard::new(0.12, 3000);
    assert_eq!(
        guard.report("alice", VideoLayer::High, 30, 20, 1000),
        VideoLayer::Low
    );
    assert!(guard.is_degraded("alice"));
    assert_eq!(
        guard.report("alice", VideoLayer::Low, 15, 15, 2000),
        VideoLayer::Low
    );
    assert_eq!(
        guard.report("alice", VideoLayer::Low, 15, 15, 1000),
        VideoLayer::High
    );
    assert!(!guard.is_degraded("alice"));
}

#[test]
fn benchmark_rust_sframe_chacha20_poly1305_throughput() {
    let room_tag = compute_room_tag("bench-room");
    let key = derive_media_key(&[0x77u8; 32], &room_tag);
    let payload = vec![0xabu8; 5000];
    let mut header = CallV4Header {
        room_tag,
        sender_tag: 0x1234_5678,
        track_id: TRACK_VIDEO_HIGH,
        flags: FLAG_ENCRYPTED,
        key_epoch: 1,
        seq: 0,
        timestamp_us: 0,
    };
    // Warmup
    let ct = seal_frame(&key, &header, &payload).unwrap();
    assert_eq!(open_frame(&key, &header, &ct).unwrap().len(), payload.len());

    let iters = 1000u32;
    let t0 = Instant::now();
    for seq in 0..iters {
        header.seq = seq;
        let ct = seal_frame(&key, &header, &payload).unwrap();
        let plain = open_frame(&key, &header, &ct).unwrap();
        assert_eq!(plain.len(), 5000);
    }
    let elapsed_us = t0.elapsed().as_micros();
    let per_roundtrip_us = elapsed_us as f64 / f64::from(iters);
    println!(
        "RUST_IC04_BENCHMARK 5KB_seal_plus_open_us={per_roundtrip_us:.2} total_1000_ms={:.2}",
        elapsed_us as f64 / 1000.0
    );
    #[cfg(debug_assertions)]
    assert!(per_roundtrip_us < 2500.0);
    #[cfg(not(debug_assertions))]
    assert!(per_roundtrip_us < 100.0);
}

#[test]
fn replay_bitmap_handles_out_of_order_boundaries_and_u32_wraparound() {
    let room_tag = compute_room_tag("replay-bitmap-room");
    let now = Instant::now();
    let mk = |seq: u32| {
        encode_frame(&CallV4Frame {
            header: CallV4Header {
                room_tag,
                sender_tag: 0x1234_5678,
                track_id: TRACK_AUDIO,
                flags: FLAG_ENCRYPTED,
                key_epoch: 1,
                seq,
                timestamp_us: 1000,
            },
            payload: vec![7u8; 24],
        })
        .pop()
        .unwrap()
    };

    let mut rx = CallV4Receiver::new_deferred(room_tag);
    let f300 = rx.receive(&mk(300), now).unwrap();
    assert!(rx.accept_verified(&f300.header, now));
    // behind = 255 -> accepted
    let f45 = rx.receive(&mk(45), now).unwrap();
    assert!(rx.accept_verified(&f45.header, now));
    // duplicate 45 -> rejected; behind = 256 -> rejected
    assert!(rx.receive(&mk(45), now).is_none());
    assert!(rx.receive(&mk(44), now).is_none());

    // Large jump >= 256 clears old bitmap cleanly
    let f900 = rx.receive(&mk(900), now).unwrap();
    assert!(rx.accept_verified(&f900.header, now));
    assert!(rx.receive(&mk(644), now).is_none());
    let f645 = rx.receive(&mk(645), now).unwrap();
    assert!(rx.accept_verified(&f645.header, now));

    // Wraparound across u32::MAX -> 0
    let mut rx_wrap = CallV4Receiver::new_deferred(room_tag);
    let f_max = rx_wrap.receive(&mk(u32::MAX - 1), now).unwrap();
    assert!(rx_wrap.accept_verified(&f_max.header, now));
    let f_one = rx_wrap.receive(&mk(1), now).unwrap();
    assert!(rx_wrap.accept_verified(&f_one.header, now));
    let f_ff = rx_wrap.receive(&mk(u32::MAX), now).unwrap();
    assert!(rx_wrap.accept_verified(&f_ff.header, now));
    assert!(rx_wrap.receive(&mk(u32::MAX - 1), now).is_none());
    assert!(rx_wrap.receive(&mk(u32::MAX), now).is_none());
}

#[test]
fn origin_commit_flush_binary_verifies_identically() {
    let room_tag = compute_room_tag("flush-bin-room");
    let secret = [0x42u8; 32];
    let secp = secp256k1::Secp256k1::new();
    let kp = secp256k1::Keypair::from_seckey_slice(&secp, &secret).unwrap();
    let (xonly, _) = kp.x_only_public_key();
    let xbytes = xonly.serialize();
    let tag = super::wire::sender_tag_from_xonly(&xbytes);
    let media_key = derive_media_key(&[0x99u8; 32], &room_tag);

    let mut signer = OriginCommitSigner::new(secret, room_tag, tag);
    let mut verifier = OriginCommitVerifier::new(room_tag);
    assert!(verifier.register_sender(tag, &xbytes));

    for seq in 1..=8u32 {
        let hdr = CallV4Header {
            room_tag,
            sender_tag: tag,
            track_id: TRACK_AUDIO,
            flags: FLAG_ENCRYPTED,
            key_epoch: 1,
            seq,
            timestamp_us: u64::from(seq) * 20_000,
        };
        let ct = seal_frame(&media_key, &hdr, &[seq as u8; 40]).unwrap();
        signer.record(&hdr, &ct);
        verifier.observe_frame(&hdr, &ct);
    }
    let bin = signer.flush_binary().unwrap();
    assert!(is_origin_commit_packet(&bin));
    let decoded = decode_origin_commit_binary(&bin, Some(&room_tag)).unwrap();
    let res = verifier.verify_commit(&decoded);
    assert!(res.ok && res.verified == 8 && res.forged == 0);
}

#[test]
fn track_aware_sharding_splits_hd_video_and_shared_forwarder_zero_copy() {
    use super::topology::{route_options_for_track, CallTopologyMode, HIGH_BITRATE_TARGET_FANOUT};
    use super::wire::{TRACK_SCREEN, TRACK_VIDEO_LOW};

    let base = ListenerRouteOptions::default();
    assert_eq!(HIGH_BITRATE_TARGET_FANOUT, 5);
    assert_eq!(route_options_for_track(TRACK_AUDIO, base).target_fanout, 16);
    assert_eq!(route_options_for_track(TRACK_VIDEO_LOW, base).target_fanout, 16);
    assert_eq!(route_options_for_track(TRACK_VIDEO_HIGH, base).target_fanout, 5);
    assert_eq!(route_options_for_track(TRACK_SCREEN, base).target_fanout, 5);

    let peers: Vec<String> = (0..16)
        .map(|i| format!("02{:08x}{}", i + 1, "0".repeat(56)))
        .collect();
    let tags: Vec<u32> = peers
        .iter()
        .map(|p| sender_tag_from_peer(p).unwrap())
        .collect();
    let mut topo = CallTopology::new(peers[15].clone());
    for i in 0..16 {
        topo.update_capability(PeerCapability {
            peer: peers[i].clone(),
            direct: true,
            rtt_ms: 20,
            uplink_kbps: if i < 4 { 30_000 } else { 4_000 },
            mobile: i >= 4,
            background: false,
            max_fanout: if i < 4 { 16 } else { 0 },
            overloaded: false,
        });
    }
    let audio_up = topo.sender_upload_helpers_for_track(&peers[5], tags[5], TRACK_AUDIO, 0, base);
    let high_up =
        topo.sender_upload_helpers_for_track(&peers[5], tags[5], TRACK_VIDEO_HIGH, 0, base);
    let screen_up =
        topo.sender_upload_helpers_for_track(&peers[5], tags[5], TRACK_SCREEN, 0, base);
    assert_eq!(audio_up.len(), 1);
    assert_eq!(high_up.len(), 3);
    assert_eq!(screen_up, high_up);
    assert_eq!(high_up[0], audio_up[0]);

    let mut used = BTreeSet::new();
    for l in 4..16 {
        if l == 5 {
            continue;
        }
        let r = topo.listener_helper_for_track(&peers[5], tags[5], TRACK_VIDEO_HIGH, &peers[l], 0, base);
        assert_eq!(r.mode, CallTopologyMode::Assisted);
        let p = r.primary.unwrap();
        let s = r.standby.unwrap();
        assert!(high_up.contains(&p) && high_up.contains(&s) && p != s);
        used.insert(p);
    }
    assert!(used.len() >= 2);

    // Verify zero-copy ingest_datagram_shared shares the exact same Arc<[u8]> across subscribers & NACK cache.
    let room_tag = compute_room_tag("shared-video-fwd");
    let mut fwd = CallForwarder::new(room_tag);
    fwd.set_subscriptions(
        &peers[6],
        &[ForwarderSubscriptionEntry {
            sender_tag: tags[5],
            tracks: vec![TRACK_VIDEO_HIGH],
        }],
    );
    fwd.set_subscriptions(
        &peers[7],
        &[ForwarderSubscriptionEntry {
            sender_tag: tags[5],
            tracks: vec![TRACK_VIDEO_HIGH],
        }],
    );
    let pkts = encode_frame(&CallV4Frame {
        header: CallV4Header {
            room_tag,
            sender_tag: tags[5],
            track_id: TRACK_VIDEO_HIGH,
            flags: FLAG_ENCRYPTED | FLAG_KEYFRAME,
            key_epoch: 1,
            seq: 1,
            timestamp_us: 33_333,
        },
        payload: vec![0x55u8; 2500],
    });
    let now = Instant::now();
    let decisions = fwd.ingest_datagram_shared(&peers[5], &pkts[0], now, |_| 0);
    assert_eq!(decisions.len(), 2);
    assert!(std::sync::Arc::ptr_eq(&decisions[0].packet, &decisions[1].packet));
    let repaired = fwd.resolve_nack(
        &peers[6],
        &CallV4Nack {
            sender_tag: tags[5],
            track_id: TRACK_VIDEO_HIGH,
            seq: 1,
            missing: vec![0],
        },
        now,
    );
    assert_eq!(repaired.len(), 1);
    assert_eq!(repaired[0], pkts[0]);
}
