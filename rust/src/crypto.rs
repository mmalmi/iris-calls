//! IC04 SFrame-style ChaCha20-Poly1305 E2EE, parity-independent FIPS ECDH
//! sender-key wrapping, epoch revocation, and BIP-340 Schnorr origin commits.
//!
//! Bit-for-bit interoperable with TypeScript `callCrypto.ts` (`@fips/core`).
use super::wire::{build_aad, is_valid_track_id, CallV4Header};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit, Tag},
    ChaCha20Poly1305, Nonce,
};
use hmac::{Hmac, Mac};
use rand::RngCore;
use secp256k1::{
    ecdh::shared_secret_point, schnorr::Signature, All, Keypair, PublicKey, Secp256k1, SecretKey,
    VerifyOnly, XOnlyPublicKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::{Duration, Instant},
};

type HmacSha256 = Hmac<Sha256>;

const MEDIA_KEY_INFO: &[u8] = b"iris-call-v4-media-key";
const KEY_WRAP_INFO: &[u8] = b"iris-call-v4-key-wrap";
const ORIGIN_COMMIT_PREFIX: &[u8] = b"iris-call-v4-origin-commit:";
const REMOTE_EPOCH_GRACE: Duration = Duration::from_secs(3);
const MAX_OBSERVED: usize = 512;
const MAX_REMOTE_SENDERS: usize = 128;

#[inline]
fn media_counter(track_id: u8, key_epoch: u16, seq: u32) -> u64 {
    (u64::from(track_id) << 56) | (u64::from(key_epoch) << 40) | u64::from(seq)
}

#[inline]
fn noise_nonce(counter: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..12].copy_from_slice(&counter.to_le_bytes());
    *Nonce::from_slice(&bytes)
}

/// RFC 5869 HKDF-SHA256 producing 32 bytes (single T(1) block).
pub fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let Ok(mut extract) =
        <HmacSha256 as Mac>::new_from_slice(if salt.is_empty() { &[0u8; 32] } else { salt })
    else {
        return [0u8; 32];
    };
    extract.update(ikm);
    let prk = extract.finalize().into_bytes();

    let Ok(mut expand) = <HmacSha256 as Mac>::new_from_slice(&prk) else {
        return [0u8; 32];
    };
    expand.update(info);
    expand.update(&[1u8]);
    let okm = expand.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&okm);
    out
}

pub fn derive_media_key(sender_secret: &[u8; 32], room_tag: &[u8; 8]) -> [u8; 32] {
    hkdf_sha256_32(sender_secret, room_tag, MEDIA_KEY_INFO)
}

/// Pre-expanded ChaCha20-Poly1305 key schedule for hot-path SFrame sealing and opening.
#[derive(Clone)]
pub struct FrameCipher {
    cipher: ChaCha20Poly1305,
}

impl FrameCipher {
    pub fn new(media_key: &[u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(media_key.into()),
        }
    }

    pub fn seal(&self, header: &CallV4Header, plaintext: &[u8]) -> Option<Vec<u8>> {
        let aad = build_aad(header);
        aead_seal_with_key(
            &self.cipher,
            media_counter(header.track_id, header.key_epoch, header.seq),
            plaintext,
            &aad,
        )
    }

    pub fn open(&self, header: &CallV4Header, ciphertext: &[u8]) -> Option<Vec<u8>> {
        let aad = build_aad(header);
        aead_open_with_key(
            &self.cipher,
            media_counter(header.track_id, header.key_epoch, header.seq),
            ciphertext,
            &aad,
        )
    }
}

fn aead_seal_with_key(
    cipher: &ChaCha20Poly1305,
    counter: u64,
    plaintext: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    let mut in_out = Vec::with_capacity(plaintext.len() + 16);
    in_out.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_in_place_detached(&noise_nonce(counter), aad, &mut in_out)
        .ok()?;
    in_out.extend_from_slice(tag.as_slice());
    Some(in_out)
}

fn aead_open_with_key(
    cipher: &ChaCha20Poly1305,
    counter: u64,
    ciphertext: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    if ciphertext.len() <= 16 {
        return None;
    }
    let split = ciphertext.len() - 16;
    let mut buf = ciphertext[..split].to_vec();
    let tag = Tag::<ChaCha20Poly1305>::from_slice(&ciphertext[split..]);
    cipher
        .decrypt_in_place_detached(&noise_nonce(counter), aad, &mut buf, tag)
        .ok()?;
    Some(buf)
}

fn aead_seal(key: &[u8; 32], counter: u64, plaintext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.into());
    aead_seal_with_key(&cipher, counter, plaintext, aad)
}

fn aead_open(key: &[u8; 32], counter: u64, ciphertext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    if ciphertext.len() <= 16 {
        return None;
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    aead_open_with_key(&cipher, counter, ciphertext, aad)
}

pub fn seal_frame(
    media_key: &[u8; 32],
    header: &CallV4Header,
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let aad = build_aad(header);
    aead_seal(
        media_key,
        media_counter(header.track_id, header.key_epoch, header.seq),
        plaintext,
        &aad,
    )
}

pub fn open_frame(
    media_key: &[u8; 32],
    header: &CallV4Header,
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    let aad = build_aad(header);
    aead_open(
        media_key,
        media_counter(header.track_id, header.key_epoch, header.seq),
        ciphertext,
        &aad,
    )
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[inline]
fn hex_nibble_u8(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn write_hex_bytes(dst: &mut [u8], src: &[u8]) {
    for (i, &b) in src.iter().enumerate() {
        dst[i * 2] = HEX_LOWER[(b >> 4) as usize];
        dst[i * 2 + 1] = HEX_LOWER[(b & 0x0f) as usize];
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = vec![0u8; bytes.len() * 2];
    write_hex_bytes(&mut out, bytes);
    // SAFETY: `HEX_LOWER` contains strictly ASCII bytes.
    unsafe { String::from_utf8_unchecked(out) }
}

pub fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble_u8(pair[0])?;
        let lo = hex_nibble_u8(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

#[inline]
fn hex_decode_16_lower(hex: &str) -> Option<[u8; 16]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        let hi = match bytes[i * 2] {
            b'0'..=b'9' => bytes[i * 2] - b'0',
            b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
            _ => return None,
        };
        let lo = match bytes[i * 2 + 1] {
            b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
            _ => return None,
        };
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

/// Parity-independent FIPS Noise ECDH from raw 32-byte x-only pubkey bytes.
pub fn fips_ecdh_xonly(local_secret: &[u8; 32], peer_x_only: &[u8; 32]) -> Option<[u8; 32]> {
    let secret = SecretKey::from_slice(local_secret).ok()?;
    let mut compressed = [0u8; 33];
    compressed[0] = 0x02;
    compressed[1..33].copy_from_slice(peer_x_only);
    let pubkey = PublicKey::from_slice(&compressed).ok()?;
    let point = shared_secret_point(&pubkey, &secret);
    let digest = Sha256::digest(point.get(..32)?);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Some(out)
}

/// Parity-independent FIPS Noise ECDH: SHA-256 of the raw secp256k1 x-coordinate.
/// Matches `@fips/core::ecdh` and `nvpn-fips-core::noise::handshake::ecdh`.
pub fn fips_ecdh(local_secret: &[u8; 32], peer_compressed_hex: &str) -> Option<[u8; 32]> {
    let secret = SecretKey::from_slice(local_secret).ok()?;
    let clean = peer_compressed_hex.trim();
    let peer_bytes = match clean.len() {
        66 if clean.starts_with("02") || clean.starts_with("03") => hex_decode(clean)?,
        64 => {
            let mut out = Vec::with_capacity(33);
            out.push(0x02);
            out.extend_from_slice(&hex_decode(clean)?);
            out
        }
        _ => return None,
    };
    let pubkey = PublicKey::from_slice(&peer_bytes).ok()?;
    let point = shared_secret_point(&pubkey, &secret);
    let digest = Sha256::digest(point.get(..32)?);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Some(out)
}

fn peer_x_only_bytes(peer_hex: &str) -> Option<[u8; 32]> {
    let clean = peer_hex.trim();
    let x_only_hex = match clean.len() {
        66 if clean.starts_with("02") || clean.starts_with("03") => clean.get(2..)?,
        64 => clean,
        _ => return None,
    };
    let bytes = hex_decode(x_only_hex)?;
    bytes.try_into().ok()
}

fn local_x_only_bytes(local_secret: &[u8; 32]) -> Option<[u8; 32]> {
    let secp = Secp256k1::new();
    let kp = Keypair::from_seckey_slice(&secp, local_secret).ok()?;
    let (x_only, _) = kp.x_only_public_key();
    Some(x_only.serialize())
}

fn wrap_info(sender_x_only: &[u8; 32], recipient_x_only: &[u8; 32]) -> Vec<u8> {
    let mut info = Vec::with_capacity(KEY_WRAP_INFO.len() + 64);
    info.extend_from_slice(KEY_WRAP_INFO);
    info.extend_from_slice(sender_x_only);
    info.extend_from_slice(recipient_x_only);
    info
}

fn wrap_aad(
    room_tag: &[u8; 8],
    epoch: u16,
    sender_x_only: &[u8; 32],
    recipient_x_only: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(74);
    aad.extend_from_slice(room_tag);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(sender_x_only);
    aad.extend_from_slice(recipient_x_only);
    aad
}

pub fn wrap_sender_key_with_shared(
    shared: &[u8; 32],
    sender_x_only: &[u8; 32],
    recipient_x_only: &[u8; 32],
    room_tag: &[u8; 8],
    epoch: u16,
    sender_secret: &[u8; 32],
) -> Option<[u8; 48]> {
    if epoch == 0 {
        return None;
    }
    let info = wrap_info(sender_x_only, recipient_x_only);
    let wrap_key = hkdf_sha256_32(shared, room_tag, &info);
    let sealed = aead_seal(
        &wrap_key,
        u64::from(epoch),
        sender_secret,
        &wrap_aad(room_tag, epoch, sender_x_only, recipient_x_only),
    )?;
    sealed.try_into().ok()
}

pub fn wrap_sender_key_bytes(
    local_secret: &[u8; 32],
    local_x_only: &[u8; 32],
    recipient_x_only: &[u8; 32],
    room_tag: &[u8; 8],
    epoch: u16,
    sender_secret: &[u8; 32],
) -> Option<[u8; 48]> {
    if epoch == 0 {
        return None;
    }
    let shared = fips_ecdh_xonly(local_secret, recipient_x_only)?;
    wrap_sender_key_with_shared(
        &shared,
        local_x_only,
        recipient_x_only,
        room_tag,
        epoch,
        sender_secret,
    )
}

pub fn unwrap_sender_key_with_shared(
    shared: &[u8; 32],
    local_x_only: &[u8; 32],
    sender_x_only: &[u8; 32],
    room_tag: &[u8; 8],
    epoch: u16,
    wrapped: &[u8; 48],
) -> Option<[u8; 32]> {
    if epoch == 0 {
        return None;
    }
    let info = wrap_info(sender_x_only, local_x_only);
    let wrap_key = hkdf_sha256_32(shared, room_tag, &info);
    let plain = aead_open(
        &wrap_key,
        u64::from(epoch),
        wrapped,
        &wrap_aad(room_tag, epoch, sender_x_only, local_x_only),
    )?;
    plain.try_into().ok()
}

pub fn unwrap_sender_key_bytes(
    local_secret: &[u8; 32],
    local_x_only: &[u8; 32],
    sender_x_only: &[u8; 32],
    room_tag: &[u8; 8],
    epoch: u16,
    wrapped: &[u8; 48],
) -> Option<[u8; 32]> {
    if epoch == 0 {
        return None;
    }
    let shared = fips_ecdh_xonly(local_secret, sender_x_only)?;
    unwrap_sender_key_with_shared(
        &shared,
        local_x_only,
        sender_x_only,
        room_tag,
        epoch,
        wrapped,
    )
}

pub fn wrap_sender_key(
    local_secret: &[u8; 32],
    recipient_compressed_hex: &str,
    room_tag: &[u8; 8],
    epoch: u16,
    sender_secret: &[u8; 32],
) -> Option<String> {
    if epoch == 0 {
        return None;
    }
    let sender_x_only = local_x_only_bytes(local_secret)?;
    let recipient_x_only = peer_x_only_bytes(recipient_compressed_hex)?;
    let shared = fips_ecdh(local_secret, recipient_compressed_hex)?;
    let sealed = wrap_sender_key_with_shared(
        &shared,
        &sender_x_only,
        &recipient_x_only,
        room_tag,
        epoch,
        sender_secret,
    )?;
    Some(hex_encode(&sealed))
}

pub fn unwrap_sender_key(
    local_secret: &[u8; 32],
    sender_compressed_hex: &str,
    room_tag: &[u8; 8],
    epoch: u16,
    wrapped_hex: &str,
) -> Option<[u8; 32]> {
    if epoch == 0 {
        return None;
    }
    let sealed: [u8; 48] = hex_decode(wrapped_hex)?.try_into().ok()?;
    let recipient_x_only = local_x_only_bytes(local_secret)?;
    let sender_x_only = peer_x_only_bytes(sender_compressed_hex)?;
    let shared = fips_ecdh(local_secret, sender_compressed_hex)?;
    unwrap_sender_key_with_shared(
        &shared,
        &recipient_x_only,
        &sender_x_only,
        room_tag,
        epoch,
        &sealed,
    )
}

struct RemoteEpochEntry {
    epoch: u16,
    key: [u8; 32],
    cipher: ChaCha20Poly1305,
    installed_at: Instant,
}

pub struct SenderKeyRing {
    room_tag: [u8; 8],
    epoch: u16,
    local_secret: Option<[u8; 32]>,
    local_key: Option<[u8; 32]>,
    local_cipher: Option<ChaCha20Poly1305>,
    remotes: BTreeMap<u32, Vec<RemoteEpochEntry>>,
}

impl SenderKeyRing {
    pub fn new(room_tag: [u8; 8]) -> Self {
        Self {
            room_tag,
            epoch: 0,
            local_secret: None,
            local_key: None,
            local_cipher: None,
            remotes: BTreeMap::new(),
        }
    }

    pub fn current_epoch(&self) -> u16 {
        self.epoch
    }

    pub fn local_media_key(&self) -> Option<&[u8; 32]> {
        self.local_key.as_ref()
    }

    pub fn local_sender_secret(&self) -> Option<(u16, [u8; 32])> {
        self.local_secret.map(|s| (self.epoch, s))
    }

    /// Hot-path SFrame seal reusing the cached ChaCha20-Poly1305 key schedule.
    pub fn seal_local_frame(&self, header: &CallV4Header, plaintext: &[u8]) -> Option<Vec<u8>> {
        let cipher = self.local_cipher.as_ref()?;
        let aad = build_aad(header);
        aead_seal_with_key(
            cipher,
            media_counter(header.track_id, header.key_epoch, header.seq),
            plaintext,
            &aad,
        )
    }

    /// Hot-path SFrame open reusing the cached ChaCha20-Poly1305 key schedule.
    pub fn open_remote_frame(
        &mut self,
        header: &CallV4Header,
        ciphertext: &[u8],
        now: Instant,
    ) -> Option<Vec<u8>> {
        let list = self.remotes.get_mut(&header.sender_tag)?;
        while list.len() > 1
            && list.first().is_some_and(|first| {
                now.saturating_duration_since(first.installed_at) > REMOTE_EPOCH_GRACE
            })
        {
            if let Some(mut evicted) = list.pop() {
                evicted.key.fill(0);
            }
        }
        let slot = list.iter().find(|item| item.epoch == header.key_epoch)?;
        let aad = build_aad(header);
        aead_open_with_key(
            &slot.cipher,
            media_counter(header.track_id, header.key_epoch, header.seq),
            ciphertext,
            &aad,
        )
    }

    pub fn rotate_local_epoch(&mut self) -> (u16, [u8; 32]) {
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.epoch = 1;
        }
        let mut secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);
        let key = derive_media_key(&secret, &self.room_tag);
        let cipher = ChaCha20Poly1305::new((&key).into());
        self.local_secret = Some(secret);
        self.local_key = Some(key);
        self.local_cipher = Some(cipher);
        (self.epoch, secret)
    }

    pub fn install_remote_key(
        &mut self,
        sender_tag: u32,
        epoch: u16,
        secret: &[u8; 32],
        now: Instant,
    ) {
        if epoch == 0 {
            return;
        }
        if !self.remotes.contains_key(&sender_tag) && self.remotes.len() >= MAX_REMOTE_SENDERS {
            return;
        }
        let key = derive_media_key(secret, &self.room_tag);
        let cipher = ChaCha20Poly1305::new((&key).into());
        let list = self.remotes.entry(sender_tag).or_default();
        if let Some(slot) = list.iter_mut().find(|item| item.epoch == epoch) {
            slot.key = key;
            slot.cipher = cipher;
            slot.installed_at = now;
        } else {
            list.push(RemoteEpochEntry {
                epoch,
                key,
                cipher,
                installed_at: now,
            });
            list.sort_by_key(|a| std::cmp::Reverse(a.epoch));
            while list.len() > 2 {
                if let Some(mut evicted) = list.pop() {
                    evicted.key.fill(0);
                }
            }
        }
    }

    pub fn remote_media_key(
        &mut self,
        sender_tag: u32,
        epoch: u16,
        now: Instant,
    ) -> Option<[u8; 32]> {
        let list = self.remotes.get_mut(&sender_tag)?;
        while list.len() > 1
            && list.first().is_some_and(|first| {
                now.saturating_duration_since(first.installed_at) > REMOTE_EPOCH_GRACE
            })
        {
            if let Some(mut evicted) = list.pop() {
                evicted.key.fill(0);
            }
        }
        list.iter()
            .find(|item| item.epoch == epoch)
            .map(|item| item.key)
    }

    pub fn remove_sender(&mut self, sender_tag: u32) {
        if let Some(mut list) = self.remotes.remove(&sender_tag) {
            for item in &mut list {
                item.key.fill(0);
            }
        }
    }
}

impl Drop for SenderKeyRing {
    fn drop(&mut self) {
        if let Some(s) = &mut self.local_secret {
            s.fill(0);
        }
        if let Some(k) = &mut self.local_key {
            k.fill(0);
        }
        for list in self.remotes.values_mut() {
            for item in list {
                item.key.fill(0);
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OriginCommitEntry {
    pub track_id: u8,
    pub key_epoch: u16,
    pub seq: u32,
    pub hash_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OriginCommitMessage {
    pub sender_tag: u32,
    pub entries: Vec<OriginCommitEntry>,
    pub sig_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginVerifyResult {
    pub ok: bool,
    pub verified: usize,
    pub forged: usize,
    pub forged_peers: Vec<String>,
    pub invalid_signature: bool,
}

/// Computes the 16-byte SHA-256(AAD || ciphertext) prefix used in BIP-340 origin commitments.
pub fn frame_digest16(header: &CallV4Header, ciphertext: &[u8]) -> [u8; 16] {
    let aad = build_aad(header);
    let mut hasher = Sha256::new();
    hasher.update(aad);
    hasher.update(ciphertext);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

#[inline]
fn write_u32_decimal(buf: &mut [u8], pos: &mut usize, mut v: u32) {
    let mut tmp = [0u8; 10];
    let mut i = 10;
    loop {
        i -= 1;
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let slice = &tmp[i..];
    buf[*pos..*pos + slice.len()].copy_from_slice(slice);
    *pos += slice.len();
}

/// Computes the canonical SHA-256 commitment digest over binary `(track_id, key_epoch, seq, hash16)` tuples
/// with zero heap allocations.
pub fn commit_digest_raw(
    room_tag: &[u8; 8],
    sender_tag: u32,
    entries: &[(u8, u16, u32, [u8; 16])],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ORIGIN_COMMIT_PREFIX);
    hasher.update(room_tag);
    let mut hdr_buf = [0u8; 16];
    let mut pos = 0usize;
    hdr_buf[pos] = b':';
    pos += 1;
    write_u32_decimal(&mut hdr_buf, &mut pos, sender_tag);
    hdr_buf[pos] = b':';
    pos += 1;
    hasher.update(&hdr_buf[..pos]);

    let mut row = [0u8; 64];
    for &(track_id, key_epoch, seq, hash16) in entries {
        let mut p = 0usize;
        write_u32_decimal(&mut row, &mut p, u32::from(track_id));
        row[p] = b':';
        p += 1;
        write_u32_decimal(&mut row, &mut p, u32::from(key_epoch));
        row[p] = b':';
        p += 1;
        write_u32_decimal(&mut row, &mut p, seq);
        row[p] = b':';
        p += 1;
        write_hex_bytes(&mut row[p..p + 32], &hash16);
        p += 32;
        row[p] = b';';
        p += 1;
        hasher.update(&row[..p]);
    }
    let out = hasher.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&out);
    digest
}

pub fn commit_digest(room_tag: &[u8; 8], sender_tag: u32, entries: &[OriginCommitEntry]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ORIGIN_COMMIT_PREFIX);
    hasher.update(room_tag);
    let mut hdr_buf = [0u8; 16];
    let mut pos = 0usize;
    hdr_buf[pos] = b':';
    pos += 1;
    write_u32_decimal(&mut hdr_buf, &mut pos, sender_tag);
    hdr_buf[pos] = b':';
    pos += 1;
    hasher.update(&hdr_buf[..pos]);

    let mut prefix = [0u8; 32];
    for e in entries {
        let mut p = 0usize;
        write_u32_decimal(&mut prefix, &mut p, u32::from(e.track_id));
        prefix[p] = b':';
        p += 1;
        write_u32_decimal(&mut prefix, &mut p, u32::from(e.key_epoch));
        prefix[p] = b':';
        p += 1;
        write_u32_decimal(&mut prefix, &mut p, e.seq);
        prefix[p] = b':';
        p += 1;
        hasher.update(&prefix[..p]);
        hasher.update(e.hash_hex.as_bytes());
        hasher.update(b";");
    }
    let out = hasher.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&out);
    digest
}

pub struct OriginCommitSigner {
    secp: Secp256k1<All>,
    secret: [u8; 32],
    keypair: Option<Keypair>,
    room_tag: [u8; 8],
    sender_tag: u32,
    pending: VecDeque<(u8, u16, u32, [u8; 16])>,
}

impl OriginCommitSigner {
    pub fn new(secret: [u8; 32], room_tag: [u8; 8], sender_tag: u32) -> Self {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_seckey_slice(&secp, &secret).ok();
        Self {
            secp,
            secret,
            keypair,
            room_tag,
            sender_tag,
            pending: VecDeque::with_capacity(MAX_ORIGIN_COMMIT_BINARY_ENTRIES),
        }
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn record(&mut self, header: &CallV4Header, ciphertext: &[u8]) {
        self.pending.push_back((
            header.track_id,
            header.key_epoch,
            header.seq,
            frame_digest16(header, ciphertext),
        ));
        while self.pending.len() > MAX_ORIGIN_COMMIT_BINARY_ENTRIES {
            self.pending.pop_front();
        }
    }

    pub fn flush(&mut self) -> Option<OriginCommitMessage> {
        if self.pending.is_empty() {
            return None;
        }
        let raw: Vec<(u8, u16, u32, [u8; 16])> = self.pending.drain(..).collect();
        let keypair = self.keypair.as_ref()?;
        let digest = commit_digest_raw(&self.room_tag, self.sender_tag, &raw);
        let sig = self
            .secp
            .sign_schnorr_with_rng(&digest, keypair, &mut rand::thread_rng());
        let entries = raw
            .into_iter()
            .map(|(track_id, key_epoch, seq, hash16)| OriginCommitEntry {
                track_id,
                key_epoch,
                seq,
                hash_hex: hex_encode(&hash16),
            })
            .collect();
        Some(OriginCommitMessage {
            sender_tag: self.sender_tag,
            entries,
            sig_hex: hex_encode(sig.as_ref()),
        })
    }

    /// Directly signs and packs pending frames into an IC4C binary packet without intermediate hex encoding.
    pub fn flush_binary(&mut self) -> Option<Vec<u8>> {
        if self.pending.is_empty() {
            return None;
        }
        let raw: Vec<(u8, u16, u32, [u8; 16])> = self.pending.drain(..).collect();
        if raw.len() > MAX_ORIGIN_COMMIT_BINARY_ENTRIES {
            return None;
        }
        let keypair = self.keypair.as_ref()?;
        let digest = commit_digest_raw(&self.room_tag, self.sender_tag, &raw);
        let sig = self
            .secp
            .sign_schnorr_with_rng(&digest, keypair, &mut rand::thread_rng());
        let mut out = Vec::with_capacity(ORIGIN_COMMIT_HEADER + raw.len() * ORIGIN_COMMIT_ENTRY_BYTES);
        out.extend_from_slice(b"IC4C");
        out.extend_from_slice(&self.room_tag);
        out.extend_from_slice(&self.sender_tag.to_be_bytes());
        out.extend_from_slice(sig.as_ref());
        out.push(raw.len() as u8);
        for (track_id, key_epoch, seq, hash16) in raw {
            if !is_valid_track_id(track_id) {
                return None;
            }
            out.push(track_id);
            out.extend_from_slice(&key_epoch.to_be_bytes());
            out.extend_from_slice(&seq.to_be_bytes());
            out.extend_from_slice(&hash16);
        }
        Some(out)
    }
}

impl Drop for OriginCommitSigner {
    fn drop(&mut self) {
        self.secret.fill(0);
    }
}

struct ObservedOriginFrame {
    track_id: u8,
    key_epoch: u16,
    seq: u32,
    hash: [u8; 16],
    ingress_peer: Option<String>,
}

struct SenderObserved {
    frames: BTreeMap<(u8, u16, u32), ObservedOriginFrame>,
    order: VecDeque<(u8, u16, u32)>,
}

pub struct OriginCommitVerifier {
    secp: Secp256k1<VerifyOnly>,
    room_tag: [u8; 8],
    sender_keys: BTreeMap<u32, XOnlyPublicKey>,
    observed_by_sender: BTreeMap<u32, SenderObserved>,
}

impl OriginCommitVerifier {
    pub fn new(room_tag: [u8; 8]) -> Self {
        Self {
            secp: Secp256k1::verification_only(),
            room_tag,
            sender_keys: BTreeMap::new(),
            observed_by_sender: BTreeMap::new(),
        }
    }

    pub fn register_sender(&mut self, sender_tag: u32, x_only_bytes: &[u8; 32]) -> bool {
        let Ok(pk) = XOnlyPublicKey::from_slice(x_only_bytes) else {
            return false;
        };
        self.sender_keys.insert(sender_tag, pk);
        true
    }

    pub fn unregister_sender(&mut self, sender_tag: u32) {
        self.sender_keys.remove(&sender_tag);
        self.observed_by_sender.remove(&sender_tag);
    }

    pub fn observe_frame(&mut self, header: &CallV4Header, ciphertext: &[u8]) {
        self.observe_frame_from(header, ciphertext, None);
    }

    pub fn observe_frame_from(
        &mut self,
        header: &CallV4Header,
        ciphertext: &[u8],
        ingress_peer: Option<&str>,
    ) {
        let entry = self
            .observed_by_sender
            .entry(header.sender_tag)
            .or_insert_with(|| SenderObserved {
                frames: BTreeMap::new(),
                order: VecDeque::new(),
            });
        let key = (header.track_id, header.key_epoch, header.seq);
        let obs = ObservedOriginFrame {
            track_id: header.track_id,
            key_epoch: header.key_epoch,
            seq: header.seq,
            hash: frame_digest16(header, ciphertext),
            ingress_peer: ingress_peer.map(ToOwned::to_owned),
        };
        if entry.frames.insert(key, obs).is_none() {
            entry.order.push_back(key);
        }
        while entry.frames.len() > MAX_OBSERVED {
            if let Some(old) = entry.order.pop_front() {
                entry.frames.remove(&old);
            } else {
                break;
            }
        }
    }

    pub fn verify_commit(&mut self, commit: &OriginCommitMessage) -> OriginVerifyResult {
        let invalid = || OriginVerifyResult {
            ok: false,
            verified: 0,
            forged: 0,
            forged_peers: Vec::new(),
            invalid_signature: true,
        };
        let Some(&x_only) = self.sender_keys.get(&commit.sender_tag) else {
            return invalid();
        };
        if commit.entries.is_empty() || commit.entries.len() > 64 {
            return invalid();
        }
        let mut decoded_hashes = Vec::with_capacity(commit.entries.len());
        for e in &commit.entries {
            let Some(h16) = hex_decode_16_lower(&e.hash_hex) else {
                return invalid();
            };
            decoded_hashes.push(h16);
        }
        let Some(sig_bytes) = hex_decode(&commit.sig_hex) else {
            return invalid();
        };
        let Ok(sig) = Signature::from_slice(&sig_bytes) else {
            return invalid();
        };
        let digest = commit_digest(&self.room_tag, commit.sender_tag, &commit.entries);
        if self.secp.verify_schnorr(&sig, &digest, &x_only).is_err() {
            return invalid();
        }

        let mut verified = 0usize;
        let mut forged = 0usize;
        let mut forged_peers = BTreeSet::new();
        let mut span_by_track_epoch: BTreeMap<(u8, u16), (u32, u32)> = BTreeMap::new();
        let mut per_sender = self.observed_by_sender.get_mut(&commit.sender_tag);

        for (entry, expected_hash) in commit.entries.iter().zip(decoded_hashes.iter()) {
            let te_key = (entry.track_id, entry.key_epoch);
            let seq = entry.seq;
            span_by_track_epoch
                .entry(te_key)
                .and_modify(|(min_seq, max_seq)| {
                    if min_seq.wrapping_sub(seq) < 0x8000_0000 {
                        *min_seq = seq;
                    }
                    if seq.wrapping_sub(*max_seq) < 0x8000_0000 {
                        *max_seq = seq;
                    }
                })
                .or_insert((seq, seq));
            if let Some(sender_obs) = per_sender.as_deref_mut() {
                let key = (entry.track_id, entry.key_epoch, seq);
                if let Some(seen) = sender_obs.frames.remove(&key) {
                    if &seen.hash == expected_hash {
                        verified += 1;
                    } else {
                        forged += 1;
                        if let Some(peer) = seen.ingress_peer {
                            forged_peers.insert(peer);
                        }
                    }
                }
            }
        }

        // Detect uncommitted forged frames strictly inside this signed batch's [min, max] span.
        if let Some(sender_obs) = per_sender {
            let mut to_remove = Vec::new();
            for (&key, seen) in &sender_obs.frames {
                let Some(&(min_seq, max_seq)) =
                    span_by_track_epoch.get(&(seen.track_id, seen.key_epoch))
                else {
                    continue;
                };
                let after_min =
                    seen.seq != min_seq && seen.seq.wrapping_sub(min_seq) < 0x8000_0000;
                let before_max =
                    seen.seq != max_seq && max_seq.wrapping_sub(seen.seq) < 0x8000_0000;
                if after_min && before_max {
                    to_remove.push(key);
                    forged += 1;
                    if let Some(peer) = &seen.ingress_peer {
                        forged_peers.insert(peer.clone());
                    }
                } else {
                    let behind = min_seq.wrapping_sub(seen.seq);
                    if seen.seq != min_seq && behind > 128 && behind < 0x8000_0000 {
                        to_remove.push(key);
                    }
                }
            }
            for key in to_remove {
                sender_obs.frames.remove(&key);
            }
            sender_obs
                .order
                .retain(|k| sender_obs.frames.contains_key(k));
        }

        OriginVerifyResult {
            ok: forged == 0,
            verified,
            forged,
            forged_peers: forged_peers.into_iter().collect(),
            invalid_signature: false,
        }
    }
}

/// IC4C: Compact binary wire envelope for BIP-340 Schnorr OriginCommitMessage
/// (~3.7x smaller than JSON), bit-for-bit interoperable with `@iris/calls 0.1.4`.
///   [0..4]   magic "IC4C"
///   [4..12]  room_tag (8B)
///   [12..16] sender_tag (u32 BE)
///   [16..80] sig (64B BIP-340 Schnorr signature)
///   [80]     count (1..47)
///   [81..]   count * 23B: [1B track_id][2B key_epoch BE][4B seq BE][16B hash16]
pub const ORIGIN_COMMIT_HEADER: usize = 81;
pub const ORIGIN_COMMIT_ENTRY_BYTES: usize = 23;
pub const MAX_ORIGIN_COMMIT_BINARY_ENTRIES: usize = 47;

#[inline]
pub fn is_origin_commit_packet(packet: &[u8]) -> bool {
    packet.len() >= ORIGIN_COMMIT_HEADER + ORIGIN_COMMIT_ENTRY_BYTES && packet.starts_with(b"IC4C")
}

pub fn encode_origin_commit_binary(
    room_tag: &[u8; 8],
    commit: &OriginCommitMessage,
) -> Option<Vec<u8>> {
    if commit.entries.is_empty() || commit.entries.len() > MAX_ORIGIN_COMMIT_BINARY_ENTRIES {
        return None;
    }
    let sig_bytes = hex_decode(&commit.sig_hex)?;
    if sig_bytes.len() != 64 {
        return None;
    }
    let mut out =
        Vec::with_capacity(ORIGIN_COMMIT_HEADER + commit.entries.len() * ORIGIN_COMMIT_ENTRY_BYTES);
    out.extend_from_slice(b"IC4C");
    out.extend_from_slice(room_tag);
    out.extend_from_slice(&commit.sender_tag.to_be_bytes());
    out.extend_from_slice(&sig_bytes);
    out.push(commit.entries.len() as u8);
    for e in &commit.entries {
        if !is_valid_track_id(e.track_id) {
            return None;
        }
        let hash_bytes = hex_decode(&e.hash_hex)?;
        if hash_bytes.len() != 16 {
            return None;
        }
        out.push(e.track_id);
        out.extend_from_slice(&e.key_epoch.to_be_bytes());
        out.extend_from_slice(&e.seq.to_be_bytes());
        out.extend_from_slice(&hash_bytes);
    }
    Some(out)
}

pub fn decode_origin_commit_binary(
    packet: &[u8],
    expected_room_tag: Option<&[u8; 8]>,
) -> Option<OriginCommitMessage> {
    if !is_origin_commit_packet(packet) {
        return None;
    }
    if let Some(expected) = expected_room_tag {
        if packet.get(4..12)? != expected {
            return None;
        }
    }
    let count = usize::from(*packet.get(80)?);
    if count == 0 || count > MAX_ORIGIN_COMMIT_BINARY_ENTRIES {
        return None;
    }
    if packet.len() != ORIGIN_COMMIT_HEADER + count * ORIGIN_COMMIT_ENTRY_BYTES {
        return None;
    }
    let sender_tag = u32::from_be_bytes(packet.get(12..16)?.try_into().ok()?);
    let sig_hex = hex_encode(packet.get(16..80)?);
    let mut entries = Vec::with_capacity(count);
    let mut offset = ORIGIN_COMMIT_HEADER;
    for _ in 0..count {
        let track_id = *packet.get(offset)?;
        if !is_valid_track_id(track_id) {
            return None;
        }
        let key_epoch = u16::from_be_bytes(packet.get(offset + 1..offset + 3)?.try_into().ok()?);
        let seq = u32::from_be_bytes(packet.get(offset + 3..offset + 7)?.try_into().ok()?);
        let hash_hex = hex_encode(packet.get(offset + 7..offset + 23)?);
        entries.push(OriginCommitEntry {
            track_id,
            key_epoch,
            seq,
            hash_hex,
        });
        offset += ORIGIN_COMMIT_ENTRY_BYTES;
    }
    Some(OriginCommitMessage {
        sender_tag,
        entries,
        sig_hex,
    })
}
