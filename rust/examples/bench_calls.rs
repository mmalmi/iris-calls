//! Repeatable Rust call simulations & hot-path micro-benchmarks for `iris-calls`.
//! Run with: `cargo run --release --example bench_calls`

use iris_calls::{
    crypto::{
        decode_origin_commit_binary, encode_origin_commit_binary, seal_frame, FrameCipher,
        OriginCommitSigner, OriginCommitVerifier, SenderKeyRing,
    },
    forwarder::{CallForwarder, ForwarderSubscriptionEntry},
    subscriptions::ActiveAudioSelector,
    topology::{
        quantize_rtt_ms, CallHealthMode, CallTopology, CallTopologyMode, ListenerRouteOptions,
        PeerCapability,
    },
    wire::{
        canonical_peer_from_xonly, compute_room_tag, decode_v4_bundle, encode_frame, is_v4_bundle,
        sender_tag_from_peer, CallV4Frame, CallV4Header, CallV4Nack, CallV4Receiver,
        FLAG_ENCRYPTED, FLAG_KEYFRAME, TRACK_AUDIO, TRACK_VIDEO_HIGH, TRACK_VIDEO_LOW,
    },
};
use secp256k1::{Keypair, Secp256k1};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

fn make_keys(n: usize, salt: u8) -> Vec<([u8; 32], [u8; 32], String, u32)> {
    let secp = Secp256k1::new();
    (0..n)
        .map(|i| {
            let mut secret = [0u8; 32];
            secret[31] = (i as u8).wrapping_add(1);
            secret[0] = ((i as u8).wrapping_mul(salt)).wrapping_add(11);
            let kp = Keypair::from_seckey_slice(&secp, &secret).expect("valid key");
            let (xonly, _) = kp.x_only_public_key();
            let xbytes = xonly.serialize();
            let peer = canonical_peer_from_xonly(&xbytes);
            let tag = sender_tag_from_peer(&peer).expect("valid tag");
            (secret, xbytes, peer, tag)
        })
        .collect()
}

fn to_mbps(bytes_per_sec: u64) -> f64 {
    ((bytes_per_sec as f64) * 8.0 / 1_000_000.0 * 1000.0).round() / 1000.0
}

fn sim_64p_10_talkers() -> serde_json::Value {
    let room_tag = compute_room_tag(&"64".repeat(16));
    let n = 64usize;
    let helpers = 8usize;
    let talkers = 10usize;
    let audio_fps = 50u32;
    let raw_speech = vec![0x5au8; 60];

    let keys = make_keys(n, 29);
    let peers: Vec<String> = keys.iter().map(|k| k.2.clone()).collect();
    let tags: Vec<u32> = keys.iter().map(|k| k.3).collect();
    let talker_indices: Vec<usize> = (helpers..helpers + talkers).collect();

    let t0 = Instant::now();
    let base_now = Instant::now();
    let mut topo = CallTopology::new(peers[0].clone());
    for i in 0..n {
        topo.update_capability(PeerCapability {
            peer: peers[i].clone(),
            direct: true,
            rtt_ms: quantize_rtt_ms(20),
            uplink_kbps: if i < helpers { 50_000 } else { 4_000 },
            mobile: i >= helpers,
            background: false,
            max_fanout: if i < helpers { 24 } else { 0 },
            overloaded: false,
        });
    }

    let mut forwarders: BTreeMap<String, CallForwarder> = BTreeMap::new();
    let mut helper_out_bytes: BTreeMap<String, u64> = BTreeMap::new();
    let mut helper_out_pkts: BTreeMap<String, u64> = BTreeMap::new();
    let mut listener_in_bytes: BTreeMap<String, u64> = BTreeMap::new();
    let mut listener_in_pkts: BTreeMap<String, u64> = BTreeMap::new();
    for h in 0..helpers {
        let mut fwd = CallForwarder::new(room_tag);
        fwd.set_audio_guards(10, 24, 0, 0);
        for p in &peers {
            fwd.set_subscriber_bundle_support(p, true);
        }
        forwarders.insert(peers[h].clone(), fwd);
        helper_out_bytes.insert(peers[h].clone(), 0);
        helper_out_pkts.insert(peers[h].clone(), 0);
    }

    // Receiver-driven top-4 selection (zero cleartext VAD)
    let mut selector = ActiveAudioSelector::new(4, 1500, 0.008, 1.25);
    for s in 0..talkers {
        selector.report_activity(&peers[helpers + s], 0.05 + (s as f32) * 0.02, 0, 1000);
    }
    let top4_set = selector.select(1000);
    assert_eq!(top4_set.len(), 4);
    let top4_indices: Vec<usize> = top4_set
        .iter()
        .map(|p| peers.iter().position(|x| x == p).unwrap())
        .collect();

    let opts = ListenerRouteOptions::default();
    let eligible = topo.eligible_helpers(0);
    let mut total_leaf_links_top4 = 0usize;
    let mut max_leaf_links_top4 = 0usize;

    for v in 0..n {
        let viewer = &peers[v];
        let mut by_helper: BTreeMap<String, Vec<ForwarderSubscriptionEntry>> = BTreeMap::new();
        for &s_idx in &top4_indices {
            if s_idx == v {
                continue;
            }
            let route = topo.listener_helper_for_sender_with_eligible(
                &eligible,
                &peers[s_idx],
                tags[s_idx],
                viewer,
                opts,
            );
            if route.mode == CallTopologyMode::Assisted {
                if let Some(hp) = route.primary {
                    by_helper
                        .entry(hp)
                        .or_default()
                        .push(ForwarderSubscriptionEntry {
                            sender_tag: tags[s_idx],
                            tracks: vec![TRACK_AUDIO],
                        });
                }
            }
        }
        if v >= helpers {
            total_leaf_links_top4 += by_helper.len();
            max_leaf_links_top4 = max_leaf_links_top4.max(by_helper.len());
        }
        for (hp, entries) in by_helper {
            forwarders
                .get_mut(&hp)
                .unwrap()
                .set_subscriptions(viewer, &entries);
        }
    }

    let mut ring = SenderKeyRing::new(room_tag);
    let (epoch, _) = ring.rotate_local_epoch();
    let mut signers: BTreeMap<usize, OriginCommitSigner> = talker_indices
        .iter()
        .map(|&idx| (idx, OriginCommitSigner::new(keys[idx].0, room_tag, tags[idx])))
        .collect();
    let mut speaker_up_bytes: BTreeMap<usize, u64> = talker_indices.iter().map(|&i| (i, 0)).collect();
    let mut speaker_up_pkts: BTreeMap<usize, u64> = talker_indices.iter().map(|&i| (i, 0)).collect();
    let mut unbundled_helper_pkts = 0u64;

    for tick in 0..audio_fps {
        let now = base_now + Duration::from_millis(u64::from(tick) * 20);
        for &s_idx in &talker_indices {
            let hdr = CallV4Header {
                room_tag,
                sender_tag: tags[s_idx],
                track_id: TRACK_AUDIO,
                flags: FLAG_ENCRYPTED,
                key_epoch: epoch,
                seq: tick,
                timestamp_us: u64::from(tick) * 20_000,
            };
            let sealed = ring.seal_local_frame(&hdr, &raw_speech).unwrap();
            let signer = signers.get_mut(&s_idx).unwrap();
            signer.record(&hdr, &sealed);
            let pkts = encode_frame(&CallV4Frame {
                header: hdr,
                payload: sealed,
            });
            for hp in topo.sender_upload_helpers(&peers[s_idx], tags[s_idx], u64::from(tick) * 20, opts) {
                let fwd = forwarders.get_mut(&hp).unwrap();
                if !fwd.upstream_tracks(tags[s_idx]).contains(&TRACK_AUDIO) {
                    continue;
                }
                unbundled_helper_pkts += fwd.subscribers_for(tags[s_idx], TRACK_AUDIO).len() as u64;
                for pkt in &pkts {
                    *speaker_up_bytes.get_mut(&s_idx).unwrap() += pkt.len() as u64;
                    *speaker_up_pkts.get_mut(&s_idx).unwrap() += 1;
                    let immediate = fwd.ingest_datagram(&peers[s_idx], pkt, now, |_| 0);
                    for dec in immediate {
                        *helper_out_bytes.get_mut(&hp).unwrap() += dec.packet.len() as u64;
                        *helper_out_pkts.get_mut(&hp).unwrap() += 1;
                        *listener_in_bytes.entry(dec.dst.clone()).or_default() += dec.packet.len() as u64;
                        *listener_in_pkts.entry(dec.dst).or_default() += 1;
                    }
                }
            }
            if signer.pending_count() >= 16 {
                let commit = signer.flush().unwrap();
                let bin = encode_origin_commit_binary(&room_tag, &commit).unwrap();
                *speaker_up_bytes.get_mut(&s_idx).unwrap() += bin.len() as u64;
                *speaker_up_pkts.get_mut(&s_idx).unwrap() += 1;
            }
        }
        let flush_now = now + Duration::from_millis(20);
        for (hp, fwd) in &mut forwarders {
            for dec in fwd.flush_audio_bundles(flush_now) {
                if is_v4_bundle(&dec.packet) {
                    let items = decode_v4_bundle(&dec.packet, Some(&room_tag)).expect("valid IC4B");
                    assert!(items.len() >= 2);
                }
                *helper_out_bytes.get_mut(hp).unwrap() += dec.packet.len() as u64;
                *helper_out_pkts.get_mut(hp).unwrap() += 1;
                *listener_in_bytes.entry(dec.dst.clone()).or_default() += dec.packet.len() as u64;
                *listener_in_pkts.entry(dec.dst).or_default() += 1;
            }
        }
    }
    let sim_1s_cpu_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // Uncapped 10 simultaneous shouting talkers
    let mut uncapped_fwds: BTreeMap<String, CallForwarder> = BTreeMap::new();
    let mut uncapped_helper_pkts: BTreeMap<String, u64> = BTreeMap::new();
    let mut uncapped_leaf_pkts: BTreeMap<String, u64> = BTreeMap::new();
    for h in 0..helpers {
        let mut fwd = CallForwarder::new(room_tag);
        fwd.set_audio_guards(10, 24, 0, 0);
        for p in &peers {
            fwd.set_subscriber_bundle_support(p, true);
        }
        uncapped_fwds.insert(peers[h].clone(), fwd);
        uncapped_helper_pkts.insert(peers[h].clone(), 0);
    }
    let mut total_leaf_links_10 = 0usize;
    let mut max_leaf_links_10 = 0usize;
    for v in 0..n {
        let viewer = &peers[v];
        let mut by_helper: BTreeMap<String, Vec<ForwarderSubscriptionEntry>> = BTreeMap::new();
        for &s_idx in &talker_indices {
            if s_idx == v {
                continue;
            }
            let route = topo.listener_helper_for_sender_with_eligible(
                &eligible,
                &peers[s_idx],
                tags[s_idx],
                viewer,
                opts,
            );
            if route.mode == CallTopologyMode::Assisted {
                if let Some(hp) = route.primary {
                    by_helper
                        .entry(hp)
                        .or_default()
                        .push(ForwarderSubscriptionEntry {
                            sender_tag: tags[s_idx],
                            tracks: vec![TRACK_AUDIO],
                        });
                }
            }
        }
        if v >= helpers {
            total_leaf_links_10 += by_helper.len();
            max_leaf_links_10 = max_leaf_links_10.max(by_helper.len());
        }
        for (hp, entries) in by_helper {
            uncapped_fwds
                .get_mut(&hp)
                .unwrap()
                .set_subscriptions(viewer, &entries);
        }
    }

    let mut uncapped_unbundled = 0u64;
    let mut uncapped_bundled = 0u64;
    for tick in 0..10u32 {
        let now = base_now + Duration::from_millis(u64::from(tick) * 20);
        for &s_idx in &talker_indices {
            let hdr = CallV4Header {
                room_tag,
                sender_tag: tags[s_idx],
                track_id: TRACK_AUDIO,
                flags: FLAG_ENCRYPTED,
                key_epoch: epoch,
                seq: 1000 + tick,
                timestamp_us: u64::from(tick) * 20_000,
            };
            let sealed = ring.seal_local_frame(&hdr, &raw_speech).unwrap();
            let pkt = encode_frame(&CallV4Frame {
                header: hdr,
                payload: sealed,
            })
            .pop()
            .unwrap();
            for hp in topo.sender_upload_helpers(&peers[s_idx], tags[s_idx], u64::from(tick) * 20, opts) {
                let fwd = uncapped_fwds.get_mut(&hp).unwrap();
                uncapped_unbundled += fwd.subscribers_for(tags[s_idx], TRACK_AUDIO).len() as u64;
                let _ = fwd.ingest_datagram(&peers[s_idx], &pkt, now, |_| 0);
            }
        }
        for (hp, fwd) in &mut uncapped_fwds {
            for dec in fwd.flush_audio_bundles(now + Duration::from_millis(20)) {
                uncapped_bundled += 1;
                *uncapped_helper_pkts.get_mut(hp).unwrap() += 1;
                *uncapped_leaf_pkts.entry(dec.dst).or_default() += 1;
            }
        }
    }

    let total_bundled_top4: u64 = helper_out_pkts.values().sum();
    let leaf_count = (n - helpers) as f64;
    let avg_leaf_in_top4 = peers[helpers..]
        .iter()
        .map(|p| *listener_in_pkts.get(p).unwrap_or(&0) as f64)
        .sum::<f64>()
        / leaf_count;
    let avg_leaf_in_10 = (peers[helpers..]
        .iter()
        .map(|p| *uncapped_leaf_pkts.get(p).unwrap_or(&0) as f64)
        .sum::<f64>()
        / leaf_count)
        * 5.0;

    let top4_red = ((unbundled_helper_pkts - total_bundled_top4) as f64
        / unbundled_helper_pkts.max(1) as f64)
        * 100.0;
    let uncapped_red = ((uncapped_unbundled - uncapped_bundled) as f64
        / uncapped_unbundled.max(1) as f64)
        * 100.0;
    let speaker_mbps = to_mbps(*speaker_up_bytes.values().max().unwrap_or(&0));
    let peak_helper_mbps = to_mbps(*helper_out_bytes.values().max().unwrap_or(&0));
    let peak_helper_pkts = *helper_out_pkts.values().max().unwrap_or(&0);
    let avg_links_10 = total_leaf_links_10 as f64 / leaf_count;

    assert!(speaker_mbps < 0.25, "speaker_mbps={speaker_mbps}");
    assert!(peak_helper_mbps < 3.0, "peak_helper_mbps={peak_helper_mbps}");
    assert!(peak_helper_pkts < 1500, "peak_helper_pkts={peak_helper_pkts}");
    assert!(top4_red > 30.0, "top4_red={top4_red}");
    assert!(uncapped_red > 60.0, "uncapped_red={uncapped_red}");
    assert!(avg_links_10 < 4.0, "avg_links_10={avg_links_10}");

    serde_json::json!({
        "top4_speaker_upload_mbps": speaker_mbps,
        "top4_speaker_upload_pkts_s": *speaker_up_pkts.values().max().unwrap_or(&0),
        "top4_peak_helper_mbps": peak_helper_mbps,
        "top4_peak_helper_pkts_s": peak_helper_pkts,
        "top4_total_helper_pkts_unbundled": unbundled_helper_pkts,
        "top4_total_helper_pkts_bundled": total_bundled_top4,
        "top4_bundle_reduction_pct": (top4_red * 10.0).round() / 10.0,
        "top4_avg_leaf_in_pkts_s": (avg_leaf_in_top4 * 10.0).round() / 10.0,
        "top4_avg_leaf_helper_links": ((total_leaf_links_top4 as f64 / leaf_count) * 100.0).round() / 100.0,
        "top4_max_leaf_helper_links": max_leaf_links_top4,
        "top4_1s_sim_cpu_ms": (sim_1s_cpu_ms * 100.0).round() / 100.0,
        "uncapped10_bundle_reduction_pct": (uncapped_red * 10.0).round() / 10.0,
        "uncapped10_avg_leaf_in_pkts_s": (avg_leaf_in_10 * 10.0).round() / 10.0,
        "uncapped10_avg_leaf_helper_links": ((total_leaf_links_10 as f64 / leaf_count) * 100.0).round() / 100.0,
        "uncapped10_max_leaf_helper_links": max_leaf_links_10,
        "uncapped10_peak_helper_pkts_s": *uncapped_helper_pkts.values().max().unwrap_or(&0) * 5,
    })
}

fn sim_failover() -> serde_json::Value {
    let peers: Vec<String> = (0..64)
        .map(|i| format!("02{:08x}{}", i + 1, "0".repeat(56)))
        .collect();
    let tags: Vec<u32> = peers
        .iter()
        .map(|p| sender_tag_from_peer(p).unwrap())
        .collect();
    let mut topo = CallTopology::new(peers[63].clone());
    for i in 0..64 {
        topo.update_capability(PeerCapability {
            peer: peers[i].clone(),
            direct: true,
            rtt_ms: 20,
            uplink_kbps: if i < 8 { 50_000 } else { 4_000 },
            mobile: i >= 8,
            background: false,
            max_fanout: if i < 8 { 24 } else { 0 },
            overloaded: false,
        });
    }
    let opts = ListenerRouteOptions::default();
    let r0 = topo.listener_helper_for_sender(&peers[20], tags[20], &peers[63], 0, opts);
    assert_eq!(r0.mode, CallTopologyMode::Assisted);
    let primary0 = r0.primary.clone().unwrap();
    let standby0 = r0.standby.clone().unwrap();

    assert!(topo.mark_direct_disconnected(&primary0, 1000));
    let r1 = topo.listener_helper_for_sender(&peers[20], tags[20], &peers[63], 1000, opts);
    let promoted = r1.primary.as_deref() == Some(standby0.as_str());

    let active = topo.eligible_helpers(1000);
    for h in &active {
        topo.record_peer_activity(h, 1000);
    }
    for h in active.iter().skip(4) {
        topo.record_peer_activity(h, 5000);
    }
    let expired = topo.expire_stale_helpers(active.iter().map(String::as_str), 4500, 6000);
    assert_eq!(expired.len(), 4);
    let h5 = topo.topology_health(6000, 12);
    assert_eq!(h5.mode, CallHealthMode::Assisted);
    assert_eq!(h5.eligible_helpers, 3);

    for h in topo.eligible_helpers(6000) {
        topo.mark_helper_unhealthy(&h, 6000);
    }
    let h0 = topo.topology_health(6000, 12);
    assert_eq!(h0.mode, CallHealthMode::Degraded);
    assert_eq!(h0.recommended_audio_cap, 2);

    serde_json::json!({
        "warm_standby_promoted_0_5_rtt": promoted,
        "remaining_after_5_drops": h5.eligible_helpers,
        "zero_helper_mode": "degraded",
        "zero_helper_audio_cap": h0.recommended_audio_cap,
    })
}

fn sim_video_production_routing() -> serde_json::Value {
    let run_scenario = |n: usize, helpers: usize, thumbnails: usize, salt: u8| -> serde_json::Value {
        let room_tag = compute_room_tag(&format!("vid-{n}-{helpers}"));
        let keys = make_keys(n, salt);
        let peers: Vec<String> = keys.iter().map(|k| k.2.clone()).collect();
        let tags: Vec<u32> = keys.iter().map(|k| k.3).collect();

        let mut topo = CallTopology::new(peers[0].clone());
        for i in 0..n {
            topo.update_capability(PeerCapability {
                peer: peers[i].clone(),
                direct: true,
                rtt_ms: 20,
                uplink_kbps: if i < helpers { 50_000 } else { 4_000 },
                mobile: i >= helpers,
                background: false,
                max_fanout: if i < helpers { 24 } else { 0 },
                overloaded: false,
            });
        }
        let mut forwarders: BTreeMap<String, CallForwarder> = BTreeMap::new();
        let mut helper_out_bytes: BTreeMap<String, u64> = BTreeMap::new();
        let mut helper_out_pkts: BTreeMap<String, u64> = BTreeMap::new();
        for h in 0..helpers {
            forwarders.insert(peers[h].clone(), CallForwarder::new(room_tag));
            helper_out_bytes.insert(peers[h].clone(), 0);
            helper_out_pkts.insert(peers[h].clone(), 0);
        }

        let eligible = topo.eligible_helpers(0);
        let opts = ListenerRouteOptions::default();
        let presenter_idx = helpers;
        for v in 0..n {
            let viewer = &peers[v];
            let mut by_helper: BTreeMap<String, Vec<ForwarderSubscriptionEntry>> = BTreeMap::new();
            let mut add_sub = |hp: String, sender_tag: u32, track: u8| {
                let list = by_helper.entry(hp).or_default();
                if let Some(existing) = list.iter_mut().find(|e| e.sender_tag == sender_tag) {
                    if !existing.tracks.contains(&track) {
                        existing.tracks.push(track);
                    }
                } else {
                    list.push(ForwarderSubscriptionEntry {
                        sender_tag,
                        tracks: vec![track],
                    });
                }
            };
            if v != presenter_idx {
                let hd_route = topo.listener_helper_for_track_with_eligible(
                    &eligible,
                    &peers[presenter_idx],
                    tags[presenter_idx],
                    TRACK_VIDEO_HIGH,
                    viewer,
                    opts,
                );
                if hd_route.mode == CallTopologyMode::Assisted {
                    if let Some(hp) = hd_route.primary {
                        add_sub(hp, tags[presenter_idx], TRACK_VIDEO_HIGH);
                    }
                }
            }
            for t in 1..=thumbnails {
                let s_idx = presenter_idx + t;
                if s_idx >= n || s_idx == v {
                    continue;
                }
                let low_route = topo.listener_helper_for_track_with_eligible(
                    &eligible,
                    &peers[s_idx],
                    tags[s_idx],
                    TRACK_VIDEO_LOW,
                    viewer,
                    opts,
                );
                if low_route.mode == CallTopologyMode::Assisted {
                    if let Some(hp) = low_route.primary {
                        add_sub(hp, tags[s_idx], TRACK_VIDEO_LOW);
                    }
                }
            }
            for (hp, entries) in by_helper {
                forwarders
                    .get_mut(&hp)
                    .unwrap()
                    .set_subscriptions(viewer, &entries);
            }
        }

        let mut ring = SenderKeyRing::new(room_tag);
        let (epoch, _) = ring.rotate_local_epoch();
        let hd_plain = vec![0x33u8; 5000];
        let low_plain = vec![0x44u8; 1250];
        let hd_helpers: Vec<String> = forwarders
            .iter()
            .filter(|(_, f)| f.upstream_tracks(tags[presenter_idx]).contains(&TRACK_VIDEO_HIGH))
            .map(|(hp, _)| hp.clone())
            .collect();
        let mut presenter_upload_bytes = 0u64;
        let base_now = Instant::now();
        let t0 = Instant::now();

        for f in 0..30u32 {
            let hdr = CallV4Header {
                room_tag,
                sender_tag: tags[presenter_idx],
                track_id: TRACK_VIDEO_HIGH,
                flags: (if f == 0 { FLAG_KEYFRAME } else { 0 }) | FLAG_ENCRYPTED,
                key_epoch: epoch,
                seq: f + 1,
                timestamp_us: u64::from(f) * 33_333,
            };
            let sealed = ring.seal_local_frame(&hdr, &hd_plain).unwrap();
            let pkts = encode_frame(&CallV4Frame {
                header: hdr,
                payload: sealed,
            });
            let now = base_now + Duration::from_millis(u64::from(f) * 33);
            for hp in &hd_helpers {
                let fwd = forwarders.get_mut(hp).unwrap();
                for pkt in &pkts {
                    presenter_upload_bytes += pkt.len() as u64;
                    for dec in fwd.ingest_datagram(&peers[presenter_idx], pkt, now, |_| 0) {
                        *helper_out_bytes.get_mut(hp).unwrap() += dec.packet.len() as u64;
                        *helper_out_pkts.get_mut(hp).unwrap() += 1;
                    }
                }
            }
        }
        for t in 1..=thumbnails {
            let s_idx = presenter_idx + t;
            if s_idx >= n {
                continue;
            }
            let low_helpers: Vec<String> = forwarders
                .iter()
                .filter(|(_, f)| f.upstream_tracks(tags[s_idx]).contains(&TRACK_VIDEO_LOW))
                .map(|(hp, _)| hp.clone())
                .collect();
            for f in 0..15u32 {
                let hdr = CallV4Header {
                    room_tag,
                    sender_tag: tags[s_idx],
                    track_id: TRACK_VIDEO_LOW,
                    flags: (if f == 0 { FLAG_KEYFRAME } else { 0 }) | FLAG_ENCRYPTED,
                    key_epoch: epoch,
                    seq: f + 1,
                    timestamp_us: u64::from(f) * 66_666,
                };
                let sealed = ring.seal_local_frame(&hdr, &low_plain).unwrap();
                let pkts = encode_frame(&CallV4Frame {
                    header: hdr,
                    payload: sealed,
                });
                let now = base_now + Duration::from_millis(u64::from(f) * 66);
                for hp in &low_helpers {
                    let fwd = forwarders.get_mut(hp).unwrap();
                    for pkt in &pkts {
                        for dec in fwd.ingest_datagram(&peers[s_idx], pkt, now, |_| 0) {
                            *helper_out_bytes.get_mut(hp).unwrap() += dec.packet.len() as u64;
                            *helper_out_pkts.get_mut(hp).unwrap() += 1;
                        }
                    }
                }
            }
        }
        let cpu_ms = t0.elapsed().as_secs_f64() * 1000.0;
        serde_json::json!({
            "hd_upload_helpers": hd_helpers.len(),
            "presenter_upload_mbps": to_mbps(presenter_upload_bytes),
            "peak_helper_mbps": to_mbps(*helper_out_bytes.values().max().unwrap_or(&0)),
            "peak_helper_pkts_s": *helper_out_pkts.values().max().unwrap_or(&0),
            "sim_1s_cpu_ms": (cpu_ms * 100.0).round() / 100.0,
        })
    };

    let s16 = run_scenario(16, 4, 8, 37);
    let s20 = run_scenario(20, 4, 8, 41);
    let s50 = run_scenario(50, 8, 0, 43);
    assert_eq!(s16["hd_upload_helpers"].as_u64(), Some(3));
    assert!(s16["peak_helper_mbps"].as_f64().unwrap() < 15.0);
    assert_eq!(s20["hd_upload_helpers"].as_u64(), Some(4));
    assert!(s20["peak_helper_mbps"].as_f64().unwrap() < 16.0);
    assert_eq!(s50["hd_upload_helpers"].as_u64(), Some(4));
    assert!(s50["peak_helper_mbps"].as_f64().unwrap() < 20.0);
    serde_json::json!({
        "interactive_16p_1hd_8low_4helpers": s16,
        "interactive_20p_1hd_8low_4helpers": s20,
        "stage_50p_1hd_8helpers": s50,
    })
}

fn micro_benchmarks() -> serde_json::Value {
    let room_tag = compute_room_tag("micro-bench-room");
    let keys = make_keys(1, 31);
    let (alice_secret, alice_xonly, ref alice_peer, alice_tag) = keys[0];
    let mut ring = SenderKeyRing::new(room_tag);
    let (epoch, _) = ring.rotate_local_epoch();
    let media_key = *ring.local_media_key().unwrap();
    let cipher = FrameCipher::new(&media_key);

    // 1. SFrame seal+open 5KB video (cached FrameCipher + one-shot)
    let hd_plain = vec![0xabu8; 5000];
    let mut hd_hdr = CallV4Header {
        room_tag,
        sender_tag: alice_tag,
        track_id: TRACK_VIDEO_HIGH,
        flags: FLAG_ENCRYPTED | FLAG_KEYFRAME,
        key_epoch: epoch,
        seq: 1,
        timestamp_us: 33_333,
    };
    let hd_iters = 5_000u32;
    let t0 = Instant::now();
    for i in 0..hd_iters {
        hd_hdr.seq = i + 1000;
        let ct = cipher.seal(&hd_hdr, &hd_plain).unwrap();
        let pt = cipher.open(&hd_hdr, &ct).unwrap();
        assert_eq!(pt.len(), 5000);
    }
    let sframe_5kb_us = t0.elapsed().as_secs_f64() * 1e6 / f64::from(hd_iters);

    // 2. SFrame seal+open 60B audio
    let aud_plain = vec![0x5au8; 60];
    let mut aud_hdr = CallV4Header {
        room_tag,
        sender_tag: alice_tag,
        track_id: TRACK_AUDIO,
        flags: FLAG_ENCRYPTED,
        key_epoch: epoch,
        seq: 1,
        timestamp_us: 20_000,
    };
    let aud_iters = 50_000u32;
    let t0 = Instant::now();
    for i in 0..aud_iters {
        aud_hdr.seq = i + 1000;
        let ct = cipher.seal(&aud_hdr, &aud_plain).unwrap();
        let pt = cipher.open(&aud_hdr, &ct).unwrap();
        assert_eq!(pt.len(), 60);
    }
    let sframe_60b_us = t0.elapsed().as_secs_f64() * 1e6 / f64::from(aud_iters);

    // 3. CallV4Receiver audio frames (20,000 frames across 10 senders)
    let rx_count = 20_000u32;
    let rx_packets: Vec<Vec<u8>> = (0..rx_count)
        .map(|i| {
            let sender_tag = alice_tag.wrapping_add(i % 10);
            encode_frame(&CallV4Frame {
                header: CallV4Header {
                    room_tag,
                    sender_tag,
                    track_id: TRACK_AUDIO,
                    flags: FLAG_ENCRYPTED,
                    key_epoch: epoch,
                    seq: (i / 10) + 1,
                    timestamp_us: u64::from(i) * 2000,
                },
                payload: vec![(i & 0xff) as u8; 76],
            })
            .pop()
            .unwrap()
        })
        .collect();
    let mut rx = CallV4Receiver::new_deferred(room_tag);
    let base_now = Instant::now();
    let t0 = Instant::now();
    for (i, pkt) in rx_packets.iter().enumerate() {
        let now = base_now + Duration::from_millis((i as u64) * 2);
        let frame = rx.receive(pkt, now).expect("rx ok");
        assert!(rx.accept_verified(&frame.header, now));
    }
    let receiver_audio_us = t0.elapsed().as_secs_f64() * 1e6 / f64::from(rx_count);

    // 4. CallForwarder ingest + IC4B bundle flush (1,000 ticks x 4 talkers x 16 subs)
    let sub_peers: Vec<String> = (0..16)
        .map(|i| format!("02{:08x}{}", i + 100, "0".repeat(56)))
        .collect();
    let talker_peers: Vec<String> = (0..4)
        .map(|i| format!("02{:08x}{}", i + 20, "0".repeat(56)))
        .collect();
    let talker_tags: Vec<u32> = talker_peers
        .iter()
        .map(|p| sender_tag_from_peer(p).unwrap())
        .collect();
    let mut fwd = CallForwarder::new(room_tag);
    fwd.set_audio_guards(10, 24, 0, 0);
    let entries: Vec<ForwarderSubscriptionEntry> = talker_tags
        .iter()
        .map(|&t| ForwarderSubscriptionEntry {
            sender_tag: t,
            tracks: vec![TRACK_AUDIO],
        })
        .collect();
    for sub in &sub_peers {
        fwd.set_subscriber_bundle_support(sub, true);
        fwd.set_subscriptions(sub, &entries);
    }
    let talker_pkts: Vec<Vec<u8>> = talker_tags
        .iter()
        .enumerate()
        .map(|(i, &tag)| {
            encode_frame(&CallV4Frame {
                header: CallV4Header {
                    room_tag,
                    sender_tag: tag,
                    track_id: TRACK_AUDIO,
                    flags: FLAG_ENCRYPTED,
                    key_epoch: epoch,
                    seq: (i as u32) + 1,
                    timestamp_us: 20_000,
                },
                payload: vec![i as u8; 76],
            })
            .pop()
            .unwrap()
        })
        .collect();
    let fwd_ticks = 1_000u64;
    let mut out_total = 0usize;
    let t0 = Instant::now();
    for tick in 0..fwd_ticks {
        let now = base_now + Duration::from_millis(tick * 20);
        for s in 0..4 {
            let _ = fwd.ingest_datagram(&talker_peers[s], &talker_pkts[s], now, |_| 0);
        }
        out_total += fwd.flush_audio_bundles(now + Duration::from_millis(20)).len();
    }
    let forwarder_tick_us = t0.elapsed().as_secs_f64() * 1e6 / (fwd_ticks as f64);

    // 5. CallTopology 64-peer route computation (56 leaves x 10 speakers = 560 routes)
    let peers64: Vec<String> = (0..64)
        .map(|i| format!("02{:08x}{}", i + 1, "0".repeat(56)))
        .collect();
    let tags64: Vec<u32> = peers64
        .iter()
        .map(|p| sender_tag_from_peer(p).unwrap())
        .collect();
    let mut topo64 = CallTopology::new(peers64[0].clone());
    for i in 0..64 {
        topo64.update_capability(PeerCapability {
            peer: peers64[i].clone(),
            direct: true,
            rtt_ms: 20,
            uplink_kbps: if i < 8 { 50_000 } else { 4_000 },
            mobile: i >= 8,
            background: false,
            max_fanout: if i < 8 { 24 } else { 0 },
            overloaded: false,
        });
    }
    let opts = ListenerRouteOptions::default();
    let topo_rounds = 200u32;
    let t0 = Instant::now();
    let mut route_sink = 0usize;
    for _ in 0..topo_rounds {
        let eligible = topo64.eligible_helpers(0);
        for l in 8..64 {
            for s in 8..18 {
                let r = topo64.listener_helper_for_sender_with_eligible(
                    &eligible,
                    &peers64[s],
                    tags64[s],
                    &peers64[l],
                    opts,
                );
                if r.primary.is_some() {
                    route_sink += 1;
                }
            }
        }
    }
    let topo64_us = t0.elapsed().as_secs_f64() * 1e6 / f64::from(topo_rounds);

    // 6. OriginCommit record(16) + flush + IC4C encode/decode + verify
    let mut signer = OriginCommitSigner::new(alice_secret, room_tag, alice_tag);
    let mut verifier = OriginCommitVerifier::new(room_tag);
    assert!(verifier.register_sender(alice_tag, &alice_xonly));
    let sample_ct = seal_frame(&media_key, &aud_hdr, &aud_plain).unwrap();
    let commit_iters = 500u32;
    let t0 = Instant::now();
    for c in 0..commit_iters {
        for i in 0..16u32 {
            let h = CallV4Header {
                seq: 10_000 + c * 16 + i,
                ..aud_hdr
            };
            signer.record(&h, &sample_ct);
            verifier.observe_frame_from(&h, &sample_ct, Some(alice_peer));
        }
        let commit = signer.flush().unwrap();
        let bin = encode_origin_commit_binary(&room_tag, &commit).unwrap();
        let decoded = decode_origin_commit_binary(&bin, Some(&room_tag)).unwrap();
        let res = verifier.verify_commit(&decoded);
        assert!(res.ok && res.verified == 16);
    }
    let origin_commit_16_us = t0.elapsed().as_secs_f64() * 1e6 / f64::from(commit_iters);

    // 7. Video 5-fragment HD reassembly (2,000 frames = 10,000 fragments)
    let vid_frames = 2_000u32;
    let vid_rx_pkts: Vec<Vec<Vec<u8>>> = (0..vid_frames)
        .map(|i| {
            encode_frame(&CallV4Frame {
                header: CallV4Header {
                    room_tag,
                    sender_tag: alice_tag,
                    track_id: TRACK_VIDEO_HIGH,
                    flags: FLAG_ENCRYPTED | if i % 30 == 0 { FLAG_KEYFRAME } else { 0 },
                    key_epoch: epoch,
                    seq: i + 1,
                    timestamp_us: u64::from(i) * 33_333,
                },
                payload: vec![(i & 0xff) as u8; 5016],
            })
        })
        .collect();
    let mut vid_rx = CallV4Receiver::new_deferred(room_tag);
    let t0 = Instant::now();
    for (i, pkts) in vid_rx_pkts.iter().enumerate() {
        let now = base_now + Duration::from_millis((i as u64) * 33);
        let mut assembled = None;
        for p in pkts {
            assembled = vid_rx.receive(p, now);
        }
        let f = assembled.expect("vid rx ok");
        assert!(vid_rx.accept_verified(&f.header, now));
    }
    let video_reassembly_5frag_us = t0.elapsed().as_secs_f64() * 1e6 / f64::from(vid_frames);

    // 8. Video forwarder ingest (5-fragment HD frame -> NACK cache + 16 subscribers) + NACK repair
    let mut vid_fwd = CallForwarder::new(room_tag);
    let vid_sub_entries = vec![ForwarderSubscriptionEntry {
        sender_tag: alice_tag,
        tracks: vec![TRACK_VIDEO_HIGH],
    }];
    for sub in &sub_peers {
        vid_fwd.set_subscriptions(sub, &vid_sub_entries);
    }
    let vid_fwd_frames = 600usize;
    let mut vid_out_total = 0usize;
    let t0 = Instant::now();
    for i in 0..vid_fwd_frames {
        let now = base_now + Duration::from_millis((i as u64) * 33);
        for p in &vid_rx_pkts[i] {
            vid_out_total += vid_fwd.ingest_datagram(alice_peer, p, now, |_| 0).len();
        }
    }
    let video_forwarder_5frag_16sub_us = t0.elapsed().as_secs_f64() * 1e6 / (vid_fwd_frames as f64);

    let mut vid_shared_total = 0usize;
    let t0 = Instant::now();
    for i in 0..vid_fwd_frames {
        let now = base_now + Duration::from_millis(((i + 700) as u64) * 33);
        for p in &vid_rx_pkts[i + 700] {
            vid_shared_total += vid_fwd
                .ingest_datagram_shared(alice_peer, p, now, |_| 0)
                .len();
        }
    }
    let video_forwarder_shared_5frag_16sub_us =
        t0.elapsed().as_secs_f64() * 1e6 / (vid_fwd_frames as f64);

    let latest_seq = (vid_fwd_frames + 700) as u32;
    let latest_now = base_now + Duration::from_millis(((vid_fwd_frames + 699) as u64) * 33 + 20);
    let nack_iters = 500usize;
    let t0 = Instant::now();
    for i in 0..nack_iters {
        let sub = &sub_peers[i % sub_peers.len()];
        let repaired = vid_fwd.resolve_nack(
            sub,
            &CallV4Nack {
                sender_tag: alice_tag,
                track_id: TRACK_VIDEO_HIGH,
                seq: latest_seq,
                missing: vec![1, 3],
            },
            latest_now,
        );
        assert_eq!(repaired.len(), 2);
    }
    let video_nack_2frag_us = t0.elapsed().as_secs_f64() * 1e6 / (nack_iters as f64);

    // Sanity check unique route count
    let _unused: BTreeSet<usize> = BTreeSet::from([route_sink, out_total + vid_out_total + vid_shared_total]);

    serde_json::json!({
        "sframe_seal_open_5kb_us": (sframe_5kb_us * 100.0).round() / 100.0,
        "sframe_seal_open_60b_us": (sframe_60b_us * 100.0).round() / 100.0,
        "receiver_audio_frame_us": (receiver_audio_us * 1000.0).round() / 1000.0,
        "forwarder_4spk_16sub_tick_us": (forwarder_tick_us * 100.0).round() / 100.0,
        "topology_64p_560routes_us": (topo64_us * 10.0).round() / 10.0,
        "origin_commit_16frames_us": (origin_commit_16_us * 10.0).round() / 10.0,
        "video_reassembly_5frag_us": (video_reassembly_5frag_us * 100.0).round() / 100.0,
        "video_forwarder_5frag_16sub_us": (video_forwarder_5frag_16sub_us * 100.0).round() / 100.0,
        "video_forwarder_shared_5frag_16sub_us": (video_forwarder_shared_5frag_16sub_us * 100.0).round() / 100.0,
        "video_nack_2frag_us": (video_nack_2frag_us * 100.0).round() / 100.0,
        "forwarder_out_datagrams_sanity": out_total + vid_out_total + vid_shared_total,
    })
}

fn main() {
    let report = serde_json::json!({
        "runtime": "rust release",
        "sim_video_production_routing": sim_video_production_routing(),
        "sim_64p_10_talkers": sim_64p_10_talkers(),
        "sim_failover": sim_failover(),
        "micro_us": micro_benchmarks(),
    });
    println!(
        "IRIS_CALLS_RS_BENCH {}",
        serde_json::to_string_pretty(&report).unwrap()
    );
}
