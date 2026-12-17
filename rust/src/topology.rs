//! Route-aware pure-P2P topology controller.
//! Bit-for-bit consensus with TypeScript `callTopology.ts` (FNV-1a + Murmur3 fmix32 HRW).
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const UNHEALTHY_COOLDOWN_MS: u64 = 15_000;
const MESH_MAX_PEERS: usize = 4;
const OVERLOAD_PENALTY: i64 = 10_000_000;

/// Target max viewers per helper for high-bitrate video (`TRACK_VIDEO_HIGH`) and screen share (`TRACK_SCREEN`).
/// Shards HD/screen across 2..4 helpers in 6..20-person rooms so a single desktop helper never absorbs 20+ Mbps alone.
pub const HIGH_BITRATE_TARGET_FANOUT: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CallTopologyMode {
    Mesh,
    Assisted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CallHealthMode {
    Mesh,
    Assisted,
    Degraded,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerCapability {
    pub peer: String,
    pub direct: bool,
    pub rtt_ms: u32,
    pub uplink_kbps: u32,
    pub mobile: bool,
    pub background: bool,
    pub max_fanout: u32,
    #[serde(default)]
    pub overloaded: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListenerRouteOptions {
    pub target_fanout: usize,
    pub max_helpers_per_sender: usize,
    pub max_pool: usize,
}

impl Default for ListenerRouteOptions {
    fn default() -> Self {
        Self {
            target_fanout: 16,
            max_helpers_per_sender: 4,
            max_pool: 8,
        }
    }
}

/// Returns track-aware routing options: tightens `target_fanout` to `HIGH_BITRATE_TARGET_FANOUT` (5)
/// for high-bitrate tracks (`TRACK_VIDEO_HIGH = 3`, `TRACK_SCREEN = 4`) while preserving `base`
/// for audio and low-bitrate thumbnails so audio retains maximal `IC4B` bundling.
#[inline]
pub fn route_options_for_track(track_id: u8, base: ListenerRouteOptions) -> ListenerRouteOptions {
    if track_id == 3 || track_id == 4 {
        ListenerRouteOptions {
            target_fanout: base.target_fanout.min(HIGH_BITRATE_TARGET_FANOUT).max(2),
            ..base
        }
    } else {
        base
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TopologyHealth {
    pub mode: CallHealthMode,
    pub total_peers: usize,
    pub eligible_helpers: usize,
    pub overloaded_helpers: usize,
    pub recommended_audio_cap: usize,
}

/// Quantizes RTT into coarse shared tiers identical to `@iris/calls 0.1.4`
/// so all peers in a large room converge on the exact same helper pool.
pub fn quantize_rtt_ms(rtt_ms: u32) -> u32 {
    if rtt_ms <= 40 {
        20
    } else if rtt_ms <= 100 {
        70
    } else if rtt_ms <= 220 {
        150
    } else {
        300
    }
}

/// Quantizes advertised uplink into coarse shared tiers so 64 peers pick the same pool.
pub fn quantize_uplink_kbps(uplink_kbps: u32, mobile: bool) -> u32 {
    if mobile {
        return 0;
    }
    if uplink_kbps >= 20_000 {
        25_000
    } else if uplink_kbps >= 8_000 {
        10_000
    } else if uplink_kbps >= 3_000 {
        4_000
    } else {
        1_000
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderHelperRoute {
    pub mode: CallTopologyMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub standby: Option<String>,
}

fn score_capability(cap: &PeerCapability) -> i64 {
    let uplink_score = i64::from(cap.uplink_kbps.min(1_000_000)) * 10;
    let fanout_score = i64::from(cap.max_fanout.min(200)) * 500;
    let latency_penalty = i64::from(cap.rtt_ms.min(1000)) * 20;
    let overload_penalty = if cap.overloaded { OVERLOAD_PENALTY } else { 0 };
    uplink_score + fanout_score - latency_penalty - overload_penalty
}

/// FNV-1a + Murmur3 fmix32 finalizer over UTF-16 code units (identical to TS `stableHash`).
#[inline]
fn fnv1a_update_ascii(mut h: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        h ^= u32::from(b);
        h = h.wrapping_mul(16777619);
    }
    h
}

#[inline]
fn fnv1a_update_str(mut h: u32, s: &str) -> u32 {
    if s.is_ascii() {
        return fnv1a_update_ascii(h, s.as_bytes());
    }
    for unit in s.encode_utf16() {
        h ^= u32::from(unit);
        h = h.wrapping_mul(16777619);
    }
    h
}

#[inline]
fn fnv1a_update_u32_decimal(h: u32, mut v: u32) -> u32 {
    let mut buf = [0u8; 10];
    let mut i = 10;
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    fnv1a_update_ascii(h, &buf[i..])
}

#[inline]
fn fmix32(mut h: u32) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x85ebca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2ae35);
    h ^= h >> 16;
    h
}

pub fn stable_hash(value: &str) -> u32 {
    fmix32(fnv1a_update_str(2166136261, value))
}

#[inline]
fn stable_hash_tag_peer(tag: u32, peer: &str) -> u32 {
    let mut h = 2166136261u32;
    h = fnv1a_update_u32_decimal(h, tag);
    h = fnv1a_update_ascii(h, b":");
    h = fnv1a_update_str(h, peer);
    fmix32(h)
}

#[inline]
fn stable_hash_pair(a: &str, b: &str) -> u32 {
    let mut h = 2166136261u32;
    h = fnv1a_update_str(h, a);
    h = fnv1a_update_ascii(h, b":");
    h = fnv1a_update_str(h, b);
    fmix32(h)
}

#[inline]
fn better_hash_rank(a: (u32, &str), b: (u32, &str)) -> bool {
    a.0 > b.0 || (a.0 == b.0 && a.1 < b.1)
}

pub struct CallTopology {
    local_peer: String,
    capabilities: BTreeMap<String, PeerCapability>,
    sorted_eligible: Vec<String>,
    unhealthy_until: BTreeMap<String, u64>,
    last_heard: BTreeMap<String, u64>,
}

impl CallTopology {
    pub fn new(local_peer: String) -> Self {
        Self {
            local_peer,
            capabilities: BTreeMap::new(),
            sorted_eligible: Vec::new(),
            unhealthy_until: BTreeMap::new(),
            last_heard: BTreeMap::new(),
        }
    }

    fn rebuild_sorted_eligible(&mut self) {
        let mut candidates: Vec<&PeerCapability> = self
            .capabilities
            .values()
            .filter(|cap| cap.direct && !cap.mobile && !cap.background && cap.max_fanout >= 2)
            .collect();
        candidates.sort_by(|a, b| {
            score_capability(b)
                .cmp(&score_capability(a))
                .then_with(|| a.peer.cmp(&b.peer))
        });
        self.sorted_eligible.clear();
        self.sorted_eligible.extend(candidates.into_iter().map(|c| c.peer.clone()));
    }

    pub fn self_peer(&self) -> &str {
        &self.local_peer
    }

    pub fn peer_count(&self) -> usize {
        self.capabilities.len()
    }

    pub fn capability(&self, peer: &str) -> Option<&PeerCapability> {
        self.capabilities.get(peer)
    }

    pub fn update_capability(&mut self, cap: PeerCapability) {
        self.capabilities.insert(cap.peer.clone(), cap);
        self.rebuild_sorted_eligible();
    }

    pub fn remove_peer(&mut self, peer: &str) {
        self.capabilities.remove(peer);
        self.unhealthy_until.remove(peer);
        self.last_heard.remove(peer);
        self.rebuild_sorted_eligible();
    }

    pub fn mark_helper_unhealthy(&mut self, peer: &str, now_ms: u64) {
        self.mark_helper_unhealthy_for(peer, now_ms, UNHEALTHY_COOLDOWN_MS);
    }

    pub fn mark_helper_unhealthy_for(&mut self, peer: &str, now_ms: u64, cooldown_ms: u64) {
        self.unhealthy_until.insert(
            peer.to_string(),
            now_ms.saturating_add(cooldown_ms.max(1000)),
        );
    }

    pub fn clear_unhealthy(&mut self, peer: &str) {
        self.unhealthy_until.remove(peer);
    }

    pub fn is_helper_unhealthy(&self, peer: &str, now_ms: u64) -> bool {
        self.unhealthy_until
            .get(peer)
            .is_some_and(|&until| now_ms < until)
    }

    /// Record any verified inbound traffic (media, pong, cap, commit) from a peer.
    pub fn record_peer_activity(&mut self, peer: &str, now_ms: u64) {
        self.last_heard.insert(peer.to_string(), now_ms);
    }

    /// Clears stale `direct: true` and immediately marks a previously eligible helper
    /// unhealthy when the local FIPS direct link drops.
    pub fn mark_direct_disconnected(&mut self, peer: &str, now_ms: u64) -> bool {
        let was_unhealthy = self.is_helper_unhealthy(peer, now_ms);
        let Some(cap) = self.capabilities.get_mut(peer) else {
            return false;
        };
        let was_eligible =
            cap.direct && !cap.mobile && !cap.background && cap.max_fanout >= 2 && !was_unhealthy;
        cap.direct = false;
        self.rebuild_sorted_eligible();
        if was_eligible {
            self.mark_helper_unhealthy(peer, now_ms);
        }
        was_eligible
    }

    /// Marks any actively used helper silent for > `stale_ms` unhealthy (default 3500-4500ms).
    /// Newly tracked helpers receive one full `stale_ms` grace window before expiring.
    pub fn expire_stale_helpers<'a, I>(
        &mut self,
        active_helpers: I,
        stale_ms: u64,
        now_ms: u64,
    ) -> Vec<String>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut expired = Vec::new();
        let mut checked = BTreeSet::new();
        for peer in active_helpers {
            if peer.is_empty() || peer == self.local_peer || !checked.insert(peer) {
                continue;
            }
            if !self.capabilities.contains_key(peer) || self.is_helper_unhealthy(peer, now_ms) {
                continue;
            }
            let Some(&heard) = self.last_heard.get(peer) else {
                self.last_heard.insert(peer.to_string(), now_ms);
                continue;
            };
            if now_ms.saturating_sub(heard) > stale_ms {
                self.mark_helper_unhealthy(peer, now_ms);
                expired.push(peer.to_string());
            }
        }
        expired
    }

    pub fn topology_health(&self, now_ms: u64, max_safe_mesh_peers: usize) -> TopologyHealth {
        let total_peers = self.capabilities.len();
        let eligible = self.eligible_helpers(now_ms);
        let overloaded_helpers = eligible
            .iter()
            .filter(|peer| self.capabilities.get(*peer).is_some_and(|c| c.overloaded))
            .count();
        if total_peers <= MESH_MAX_PEERS {
            return TopologyHealth {
                mode: CallHealthMode::Mesh,
                total_peers,
                eligible_helpers: eligible.len(),
                overloaded_helpers,
                recommended_audio_cap: 8,
            };
        }
        if !eligible.is_empty() {
            let healthy = eligible.len().saturating_sub(overloaded_helpers);
            let recommended_audio_cap = if healthy == 0 {
                2
            } else if total_peers > 16 {
                4
            } else {
                8
            };
            return TopologyHealth {
                mode: CallHealthMode::Assisted,
                total_peers,
                eligible_helpers: eligible.len(),
                overloaded_helpers,
                recommended_audio_cap,
            };
        }
        if total_peers <= max_safe_mesh_peers {
            return TopologyHealth {
                mode: CallHealthMode::Mesh,
                total_peers,
                eligible_helpers: 0,
                overloaded_helpers: 0,
                recommended_audio_cap: 4,
            };
        }
        TopologyHealth {
            mode: CallHealthMode::Degraded,
            total_peers,
            eligible_helpers: 0,
            overloaded_helpers: 0,
            recommended_audio_cap: 2,
        }
    }

    /// Recommended helper pool size scaling cleanly from 4 (<=24 peers) up to `max_pool` (8 at 48..64).
    pub fn recommended_helper_pool_size(&self, total_peers: usize, max_pool: usize) -> usize {
        if total_peers <= 24 {
            return 4;
        }
        total_peers.div_ceil(6).max(4).min(max_pool.max(4))
    }

    pub fn eligible_helpers(&self, now_ms: u64) -> Vec<String> {
        if self.unhealthy_until.is_empty() {
            return self.sorted_eligible.clone();
        }
        self.sorted_eligible
            .iter()
            .filter(|peer| !self.is_helper_unhealthy(peer, now_ms))
            .cloned()
            .collect()
    }

    fn has_any_eligible_helper(&self, now_ms: u64) -> bool {
        if self.unhealthy_until.is_empty() {
            return !self.sorted_eligible.is_empty();
        }
        self.sorted_eligible
            .iter()
            .any(|peer| !self.is_helper_unhealthy(peer, now_ms))
    }

    pub fn mode(&self, now_ms: u64) -> CallTopologyMode {
        if self.capabilities.len() <= MESH_MAX_PEERS {
            return CallTopologyMode::Mesh;
        }
        if self.has_any_eligible_helper(now_ms) {
            CallTopologyMode::Assisted
        } else {
            CallTopologyMode::Mesh
        }
    }

    pub fn route_for_sender(
        &self,
        sender_peer: &str,
        sender_tag: u32,
        now_ms: u64,
    ) -> SenderHelperRoute {
        if self.capabilities.len() <= MESH_MAX_PEERS {
            return SenderHelperRoute {
                mode: CallTopologyMode::Mesh,
                primary: None,
                standby: None,
            };
        }
        let mut best: Option<(u32, &str)> = None;
        let mut second: Option<(u32, &str)> = None;
        let mut taken = 0usize;
        for peer in &self.sorted_eligible {
            if peer == sender_peer || self.is_helper_unhealthy(peer, now_ms) {
                continue;
            }
            let cand = (stable_hash_tag_peer(sender_tag, peer), peer.as_str());
            if best.is_none_or(|b| better_hash_rank(cand, b)) {
                second = best;
                best = Some(cand);
            } else if second.is_none_or(|s| better_hash_rank(cand, s)) {
                second = Some(cand);
            }
            taken += 1;
            if taken >= 4 {
                break;
            }
        }
        let Some((_, primary)) = best else {
            return SenderHelperRoute {
                mode: CallTopologyMode::Mesh,
                primary: None,
                standby: None,
            };
        };
        SenderHelperRoute {
            mode: CallTopologyMode::Assisted,
            primary: Some(primary.to_string()),
            standby: second.map(|(_, p)| p.to_string()),
        }
    }

    /// Deterministic helper set a sender uploads to in listener-sharded large rooms.
    /// Matches `@iris/calls` `senderUploadHelpers` bit-for-bit.
    pub fn sender_upload_helpers(
        &self,
        sender_peer: &str,
        sender_tag: u32,
        now_ms: u64,
        options: ListenerRouteOptions,
    ) -> Vec<String> {
        if self.capabilities.len() <= MESH_MAX_PEERS {
            return Vec::new();
        }
        let target_fanout = options.target_fanout.max(2);
        let max_helpers_per_sender = options.max_helpers_per_sender.max(1);
        let pool_size =
            self.recommended_helper_pool_size(self.capabilities.len(), options.max_pool.max(4));
        let mut ranked: Vec<(u32, &str)> = Vec::with_capacity(pool_size);
        for peer in &self.sorted_eligible {
            if peer == sender_peer || self.is_helper_unhealthy(peer, now_ms) {
                continue;
            }
            ranked.push((stable_hash_tag_peer(sender_tag, peer), peer.as_str()));
            if ranked.len() >= pool_size {
                break;
            }
        }
        if ranked.is_empty() {
            return Vec::new();
        }
        ranked.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
        let listeners = self.capabilities.len().saturating_sub(1);
        let needed = if listeners <= target_fanout {
            1
        } else {
            listeners
                .div_ceil(target_fanout)
                .min(max_helpers_per_sender)
        };
        ranked
            .into_iter()
            .take(needed)
            .map(|(_, p)| p.to_string())
            .collect()
    }

    /// Listener-sharded route for a specific `(sender, listener)` pair.
    /// Uses listener-affine helper preference (`stableHash(listener:helper)`) over the sender's
    /// upload helper set so multiple speakers co-locate onto the same helpers per listener,
    /// maximizing IC4B bundle consolidation and cutting per-leaf helper links without load skew.
    pub fn listener_helper_for_sender(
        &self,
        sender_peer: &str,
        sender_tag: u32,
        listener_peer: &str,
        now_ms: u64,
        options: ListenerRouteOptions,
    ) -> SenderHelperRoute {
        if self.capabilities.len() <= MESH_MAX_PEERS {
            return SenderHelperRoute {
                mode: CallTopologyMode::Mesh,
                primary: None,
                standby: None,
            };
        }
        if self.unhealthy_until.is_empty() {
            return self.listener_helper_for_sender_with_eligible(
                &self.sorted_eligible,
                sender_peer,
                sender_tag,
                listener_peer,
                options,
            );
        }
        let eligible = self.eligible_helpers(now_ms);
        self.listener_helper_for_sender_with_eligible(
            &eligible,
            sender_peer,
            sender_tag,
            listener_peer,
            options,
        )
    }

    /// Hot-path variant reusing a precomputed `eligible_helpers(now_ms)` slice
    /// with zero intermediate String/Vec allocations for standard pool sizes (<= 16).
    pub fn listener_helper_for_sender_with_eligible(
        &self,
        eligible: &[String],
        sender_peer: &str,
        sender_tag: u32,
        listener_peer: &str,
        options: ListenerRouteOptions,
    ) -> SenderHelperRoute {
        if self.capabilities.len() <= MESH_MAX_PEERS || eligible.is_empty() {
            return SenderHelperRoute {
                mode: CallTopologyMode::Mesh,
                primary: None,
                standby: None,
            };
        }
        let target_fanout = options.target_fanout.max(2);
        let max_helpers_per_sender = options.max_helpers_per_sender.max(1);
        let pool_size =
            self.recommended_helper_pool_size(self.capabilities.len(), options.max_pool.max(4));

        // Stack fast-path for standard pool_size <= 16 (avoids Vec heap allocation entirely).
        let mut stack_buf = [(0u32, ""); 16];
        let mut heap_buf: Vec<(u32, &str)> = Vec::new();
        let ranked: &mut [(u32, &str)] = if pool_size <= stack_buf.len() {
            let mut len = 0usize;
            for p in eligible {
                let ps = p.as_str();
                if ps == sender_peer {
                    continue;
                }
                stack_buf[len] = (stable_hash_tag_peer(sender_tag, ps), ps);
                len += 1;
                if len >= pool_size {
                    break;
                }
            }
            &mut stack_buf[..len]
        } else {
            heap_buf.reserve(pool_size);
            for p in eligible {
                let ps = p.as_str();
                if ps == sender_peer {
                    continue;
                }
                heap_buf.push((stable_hash_tag_peer(sender_tag, ps), ps));
                if heap_buf.len() >= pool_size {
                    break;
                }
            }
            heap_buf.as_mut_slice()
        };

        if ranked.is_empty() {
            return SenderHelperRoute {
                mode: CallTopologyMode::Mesh,
                primary: None,
                standby: None,
            };
        }
        ranked.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));

        let listeners = self.capabilities.len().saturating_sub(1);
        if listeners <= target_fanout {
            if ranked[0].1 == listener_peer {
                return SenderHelperRoute {
                    mode: CallTopologyMode::Mesh,
                    primary: None,
                    standby: None,
                };
            }
            let standby = match ranked.get(1) {
                Some(&(_, p)) if p != listener_peer => Some(p.to_string()),
                _ => ranked.get(2).map(|&(_, p)| p.to_string()),
            };
            return SenderHelperRoute {
                mode: CallTopologyMode::Assisted,
                primary: Some(ranked[0].1.to_string()),
                standby,
            };
        }

        let needed = listeners
            .div_ceil(target_fanout)
            .min(max_helpers_per_sender);
        let sender_helpers = &ranked[..needed.min(ranked.len())];
        if sender_helpers.iter().any(|&(_, p)| p == listener_peer) {
            return SenderHelperRoute {
                mode: CallTopologyMode::Mesh,
                primary: None,
                standby: None,
            };
        }

        // Listener-affine single-pass top-2 over sender_helpers (zero allocations, maximizes IC4B bundling).
        let mut best: Option<(u32, &str)> = None;
        let mut second: Option<(u32, &str)> = None;
        for &(_, helper) in sender_helpers {
            let cand = (stable_hash_pair(listener_peer, helper), helper);
            if best.is_none_or(|b| better_hash_rank(cand, b)) {
                second = best;
                best = Some(cand);
            } else if second.is_none_or(|s| better_hash_rank(cand, s)) {
                second = Some(cand);
            }
        }
        let primary = best.map(|(_, p)| p);
        let standby = second.map(|(_, p)| p).or_else(|| {
            ranked
                .iter()
                .map(|&(_, h)| h)
                .find(|&h| primary != Some(h) && h != listener_peer)
        });
        SenderHelperRoute {
            mode: CallTopologyMode::Assisted,
            primary: primary.map(str::to_string),
            standby: standby.map(str::to_string),
        }
    }

    /// Track-aware upload helper set (`route_options_for_track` tightens fanout for HD video & screen).
    pub fn sender_upload_helpers_for_track(
        &self,
        sender_peer: &str,
        sender_tag: u32,
        track_id: u8,
        now_ms: u64,
        base_options: ListenerRouteOptions,
    ) -> Vec<String> {
        self.sender_upload_helpers(
            sender_peer,
            sender_tag,
            now_ms,
            route_options_for_track(track_id, base_options),
        )
    }

    /// Track-aware listener helper route (`route_options_for_track` tightens fanout for HD video & screen).
    pub fn listener_helper_for_track(
        &self,
        sender_peer: &str,
        sender_tag: u32,
        track_id: u8,
        listener_peer: &str,
        now_ms: u64,
        base_options: ListenerRouteOptions,
    ) -> SenderHelperRoute {
        self.listener_helper_for_sender(
            sender_peer,
            sender_tag,
            listener_peer,
            now_ms,
            route_options_for_track(track_id, base_options),
        )
    }

    /// Hot-path track-aware listener helper route reusing a precomputed `eligible_helpers(now_ms)` slice.
    pub fn listener_helper_for_track_with_eligible(
        &self,
        eligible: &[String],
        sender_peer: &str,
        sender_tag: u32,
        track_id: u8,
        listener_peer: &str,
        base_options: ListenerRouteOptions,
    ) -> SenderHelperRoute {
        self.listener_helper_for_sender_with_eligible(
            eligible,
            sender_peer,
            sender_tag,
            listener_peer,
            route_options_for_track(track_id, base_options),
        )
    }
}
