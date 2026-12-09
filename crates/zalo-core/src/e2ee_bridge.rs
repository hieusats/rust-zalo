//! Real Signal Protocol v3 E2EE bridge on `ZaloEngine`:
//! - Persistent local identity, signed prekey, one-time prekeys, 1:1 sessions, and group sender keys
//! - Authentic Zalo wire Base64 encryption (`0x01`/`0x03` 1:1, `0x04` group) with zero plaintext leakage
//! - Inbound `551`/`552` frame decryption with hash deduplication, deciphered caching, and OPK consumption
//! - Inbound `541` PreKeyBundle ingestion and `580`/`581`/`582` enable/disable state machine

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

use zalo_e2ee::{
    compute_safety_number, parse_peer_device_key, peer_device_key, DhKeyPair, E2eeEngine,
    GroupSenderKey, GroupSenderKeyRecord, LocalIdentity, PersistedE2eeState, PreKeyBundle,
    RatchetSession, DEVICE_MOBILE, DEVICE_PC,
};
use zalo_protocol::constants::{limits, msg_type, signal_cmd};
use zalo_protocol::crypto::sha256_hex;
use zalo_protocol::frame::WireFrame;
use zalo_protocol::models::Message;
use zalo_storage::{StoredE2eeIdentity, StoredE2eePreKey, StoredE2eeSignedPreKey};

use crate::engine::ZaloEngine;

/// Wire ciphertext ready for Zalo HTTP E2EE transport (`/api/e2ee/pc/message/sms` or `/api/e2ee/pc/group/sms`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreparedE2eeWire {
    /// Primary Base64 outer wire payload (`0x01`/`0x03` for 1:1, `0x04` for group).
    pub wire_b64: String,
    /// Per-device `(device_id, wire_b64)` ciphertexts for 1:1 multi-device fan-out.
    pub per_device_wire: Vec<(u32, String)>,
    pub is_group_e2ee: bool,
    pub target_devices: Vec<u32>,
}

/// Outgoing message persisted locally alongside any prepared E2EE wire ciphertext.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreparedOutgoingMessage {
    pub message: Message,
    pub e2ee_wire_b64: Option<String>,
    pub per_device_wire: Vec<(u32, String)>,
    pub is_group_e2ee: bool,
    pub target_devices: Vec<u32>,
}

/// Per-conversation E2EE session lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum E2eeConvState {
    Disabled,
    /// Live mode: user requested E2EE, awaiting peer PreKeyBundle (`541` / `543`).
    PendingHandshake,
    /// Active Signal session (1:1 Double Ratchet or Group SenderKey).
    Established,
}

fn vec_to_arr32(bytes: &[u8], label: &str) -> Result<[u8; 32]> {
    if bytes.len() != 32 {
        bail!("invalid {label} length {} (expected 32)", bytes.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn json_id_str(v: &Value) -> String {
    if let Some(s) = v.as_str() {
        s.to_string()
    } else if let Some(n) = v.as_i64() {
        n.to_string()
    } else if let Some(n) = v.as_u64() {
        n.to_string()
    } else {
        String::new()
    }
}

fn json_u32(v: &Value) -> Option<u32> {
    v.as_u64()
        .map(|n| n as u32)
        .or_else(|| v.as_i64().filter(|&n| n >= 0).map(|n| n as u32))
        .or_else(|| v.as_str().and_then(|s| s.parse::<u32>().ok()))
}

fn json_i64(v: &Value) -> Option<i64> {
    v.as_i64()
        .or_else(|| v.as_u64().map(|n| n as i64))
        .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
}

fn decode_b64_key(v: &Value) -> Option<Vec<u8>> {
    let s = v.as_str()?.trim();
    if s.is_empty() {
        return None;
    }
    B64.decode(s).ok()
}

impl ZaloEngine {
    pub fn is_demo_mode(&self) -> bool {
        self.session.as_ref().map(|s| s.is_demo).unwrap_or(false)
    }

    /// Persist local Signal identity keypair, signed prekey, and all active one-time prekeys to SQLite.
    pub fn persist_local_e2ee_state(&self) -> Result<()> {
        let uid = &self.e2ee.local_uid;
        self.storage.save_e2ee_identity(&StoredE2eeIdentity {
            user_id: uid.clone(),
            identity_id: format!("{uid}:{DEVICE_PC}"),
            registration_id: self.e2ee.identity.registration_id,
            public_key: self.e2ee.identity.dh_identity.public.to_vec(),
            private_key: self.e2ee.identity.dh_identity.private.to_vec(),
        })?;
        self.storage.save_e2ee_signed_prekey(
            uid,
            &StoredE2eeSignedPreKey {
                signed_prekey_id: self.e2ee.signed_pre_key_id,
                public_key: self.e2ee.signed_pre_key.public.to_vec(),
                private_key: self.e2ee.signed_pre_key.private.to_vec(),
                signature: self.e2ee.signed_pre_key_sig.to_vec(),
            },
        )?;
        let stored_pks: Vec<StoredE2eePreKey> = self
            .e2ee
            .pre_keys
            .iter()
            .map(|(&id, kp)| StoredE2eePreKey {
                prekey_id: id,
                public_key: kp.public.to_vec(),
                private_key: kp.private.to_vec(),
            })
            .collect();
        self.storage.save_e2ee_prekeys(uid, &stored_pks)?;
        Ok(())
    }

    /// Load persisted Signal identity + prekeys for `uid` from SQLite, or derive & persist once via
    /// `E2eeEngine::from_zalo_seed(uid, DEVICE_PC)`. Also restores all persisted 1:1 & group sessions.
    pub fn restore_or_init_e2ee_identity(&mut self, uid: &str) -> Result<()> {
        let target_uid = if uid.trim().is_empty() { "local" } else { uid };
        let restored = self.try_load_persisted_e2ee_engine(target_uid)?;
        if let Some(eng) = restored {
            self.e2ee = eng;
        } else {
            self.e2ee = E2eeEngine::from_zalo_seed(target_uid, DEVICE_PC);
            self.persist_local_e2ee_state()?;
        }
        self.restore_e2ee_sessions_and_groups()?;
        Ok(())
    }

    fn try_load_persisted_e2ee_engine(&self, uid: &str) -> Result<Option<E2eeEngine>> {
        let Some(stored_id) = self.storage.load_e2ee_identity(uid)? else {
            return Ok(None);
        };
        let Some(stored_spk) = self.storage.load_e2ee_signed_prekey(uid)? else {
            return Ok(None);
        };
        let stored_pks = self.storage.load_e2ee_prekeys(uid)?;

        let id_pub = vec_to_arr32(&stored_id.public_key, "identity publicKey")?;
        let id_priv = vec_to_arr32(&stored_id.private_key, "identity privateKey")?;
        let spk_pub = vec_to_arr32(&stored_spk.public_key, "signed_prekey publicKey")?;
        let spk_priv = vec_to_arr32(&stored_spk.private_key, "signed_prekey privateKey")?;

        let mut pre_keys = HashMap::with_capacity(stored_pks.len());
        for pk in stored_pks {
            if let (Ok(pub_k), Ok(priv_k)) = (
                vec_to_arr32(&pk.public_key, "prekey public"),
                vec_to_arr32(&pk.private_key, "prekey private"),
            ) {
                pre_keys.insert(
                    pk.prekey_id,
                    DhKeyPair {
                        public: pub_k,
                        private: priv_k,
                    },
                );
            }
        }

        let state = PersistedE2eeState {
            local_uid: stored_id.user_id,
            identity: LocalIdentity {
                registration_id: stored_id.registration_id,
                dh_identity: DhKeyPair {
                    public: id_pub,
                    private: id_priv,
                },
            },
            signed_pre_key_id: stored_spk.signed_prekey_id,
            signed_pre_key: DhKeyPair {
                public: spk_pub,
                private: spk_priv,
            },
            signed_pre_key_sig: stored_spk.signature,
            pre_keys,
        };

        match E2eeEngine::from_local_state(state) {
            Ok(eng) => Ok(Some(eng)),
            Err(e) => {
                tracing::warn!("Corrupt persisted E2EE identity for {uid}: {e}; regenerating");
                Ok(None)
            }
        }
    }

    /// Restore all persisted 1:1 `RatchetSession`s (`e2ee_session`) and group `GroupSenderKeyRecord`s
    /// (`e2ee_group`) into `self.e2ee`.
    pub fn restore_e2ee_sessions_and_groups(&mut self) -> Result<()> {
        for (peer_id, blob) in self.storage.load_e2ee_sessions().unwrap_or_default() {
            if let Ok(sess) = RatchetSession::from_proto_bytes(&blob) {
                let base_uid = parse_peer_device_key(&peer_id)
                    .map(|(u, _)| u.to_string())
                    .unwrap_or_else(|| peer_id.clone());
                self.e2ee.sessions.insert(peer_id, sess);
                self.e2ee_conv_states
                    .insert(base_uid, E2eeConvState::Established);
            }
        }

        for (group_key, blob) in self.storage.load_e2ee_groups().unwrap_or_default() {
            if let Ok(rec) = GroupSenderKeyRecord::from_proto_bytes(&blob) {
                let base_gid = group_key
                    .split_once(':')
                    .map(|(g, _)| g.to_string())
                    .unwrap_or_else(|| group_key.clone());
                self.e2ee.group_records.insert(group_key, rec);
                self.e2ee_conv_states
                    .insert(base_gid, E2eeConvState::Established);
            } else if let Ok(sk) = serde_json::from_slice::<GroupSenderKey>(&blob) {
                let mut rec = GroupSenderKeyRecord::new();
                rec.set_state(sk);
                let base_gid = group_key
                    .split_once(':')
                    .map(|(g, _)| g.to_string())
                    .unwrap_or_else(|| group_key.clone());
                self.e2ee.group_records.insert(group_key, rec);
                self.e2ee_conv_states
                    .insert(base_gid, E2eeConvState::Established);
            }
        }
        Ok(())
    }

    /// Returns `true` if a 1:1 Signal session (single- or multi-device) or Group SenderKey exists for `conv_id`.
    pub fn has_e2ee_session_for(&self, conv_id: &str) -> bool {
        if self.e2ee.sessions.contains_key(conv_id)
            || self.e2ee.group_records.contains_key(conv_id)
            || self.e2ee.group_keys.contains_key(conv_id)
        {
            return true;
        }
        let prefix = format!("{conv_id}.");
        self.e2ee
            .sessions
            .keys()
            .any(|k| k.starts_with(&prefix) && parse_peer_device_key(k).is_some())
    }

    /// Lookup 60-digit Safety Number for `conv_id`, checking direct session key and multi-device keys.
    pub fn safety_number_for_conv(&self, conv_id: &str) -> Option<String> {
        if let Some(sn) = self.e2ee.safety_number_for(conv_id) {
            return Some(sn);
        }
        let prefix = format!("{conv_id}.");
        let (_, sess) = self
            .e2ee
            .sessions
            .iter()
            .find(|(k, _)| k.starts_with(&prefix) && parse_peer_device_key(k).is_some())?;
        Some(compute_safety_number(
            &self.e2ee.local_uid,
            &self.e2ee.identity.dh_identity.public,
            conv_id,
            &sess.remote_identity_pub,
        ))
    }

    /// Current E2EE lifecycle state for a conversation.
    pub fn e2ee_state_for(&self, conv_id: &str) -> E2eeConvState {
        let enabled = self
            .conversations
            .iter()
            .find(|c| c.id == conv_id)
            .map(|c| c.e2ee_enabled)
            .unwrap_or(false);
        if !enabled {
            return E2eeConvState::Disabled;
        }
        if self.has_e2ee_session_for(conv_id) {
            E2eeConvState::Established
        } else {
            self.e2ee_conv_states
                .get(conv_id)
                .copied()
                .unwrap_or(E2eeConvState::PendingHandshake)
        }
    }

    /// Create and persist our own Group E2EE SenderKey for `group_id`, returning its
    /// `SenderKeyDistributionMessage` bytes to distribute to group members.
    pub fn create_group_session(&mut self, group_id: &str) -> Result<Vec<u8>> {
        let sk = GroupSenderKey::generate();
        let dist = sk.distribution_bytes();
        let mut rec = GroupSenderKeyRecord::new();
        rec.set_state(sk);
        self.storage
            .save_e2ee_group(group_id, &rec.to_proto_bytes())?;
        self.e2ee.group_records.insert(group_id.to_string(), rec);
        self.e2ee_conv_states
            .insert(group_id.to_string(), E2eeConvState::Established);
        Ok(dist)
    }

    /// Ingest a remote group member's `SenderKeyDistributionMessage` and persist it in `e2ee_group`.
    pub fn ingest_group_sender_key_distribution(
        &mut self,
        group_id: &str,
        sender_uid: &str,
        dist_bytes: &[u8],
    ) -> Result<()> {
        let record_key = format!("{group_id}:{sender_uid}");
        let rec = self
            .e2ee
            .group_records
            .entry(record_key.clone())
            .or_default();
        rec.add_from_distribution(dist_bytes)?;
        let blob = rec.to_proto_bytes();
        self.storage.save_e2ee_group(&record_key, &blob)?;
        self.e2ee_conv_states
            .insert(group_id.to_string(), E2eeConvState::Established);
        Ok(())
    }

    /// Take the most recently prepared E2EE wire ciphertext for `msg_id` (populated by `send_text_message`).
    pub fn take_prepared_e2ee(&mut self, msg_id: &str) -> Option<PreparedE2eeWire> {
        let matches = self
            .last_prepared_e2ee
            .as_ref()
            .is_some_and(|(id, _)| id == msg_id);
        if matches {
            self.last_prepared_e2ee.take().map(|(_, wire)| wire)
        } else {
            None
        }
    }

    /// Encrypt outgoing plaintext for wire transmission when `conv_id` has E2EE enabled.
    ///
    /// Returns:
    /// - `Ok(None)` when E2EE is NOT enabled on `conv_id`.
    /// - `Ok(Some(PreparedE2eeWire))` with authentic Zalo Base64 wire ciphertext (`0x01`/`0x03`/`0x04`)
    ///   and immediately persists the ratcheted session / sender key state to SQLite.
    /// - `Err(...)` in live mode if E2EE is enabled but no peer Signal session is established yet
    ///   (NEVER silently downgrades to plaintext!).
    pub fn encrypt_outgoing_for_wire(
        &mut self,
        conv_id: &str,
        plaintext: &str,
    ) -> Result<Option<PreparedE2eeWire>> {
        let Some((is_e2ee, is_group)) = self
            .conversations
            .iter()
            .find(|c| c.id == conv_id)
            .map(|c| (c.e2ee_enabled, c.is_group))
        else {
            return Ok(None);
        };

        if !is_e2ee {
            return Ok(None);
        }

        if is_group {
            if !self.e2ee.group_records.contains_key(conv_id)
                && !self.e2ee.group_keys.contains_key(conv_id)
            {
                self.create_group_session(conv_id)?;
            }
            let wire_b64 = self
                .e2ee
                .encrypt_group_wire_b64(conv_id, plaintext.as_bytes())?;
            if let Some(rec) = self.e2ee.group_records.get(conv_id) {
                self.storage
                    .save_e2ee_group(conv_id, &rec.to_proto_bytes())?;
            }
            self.e2ee_conv_states
                .insert(conv_id.to_string(), E2eeConvState::Established);
            return Ok(Some(PreparedE2eeWire {
                wire_b64,
                per_device_wire: vec![],
                is_group_e2ee: true,
                target_devices: vec![],
            }));
        }

        let prefix = format!("{conv_id}.");
        let mut device_keys: Vec<(u32, String)> = self
            .e2ee
            .sessions
            .keys()
            .filter_map(|k| {
                if k.starts_with(&prefix) {
                    let (u, dev) = parse_peer_device_key(k)?;
                    if u == conv_id {
                        return Some((dev, k.clone()));
                    }
                }
                None
            })
            .collect();
        device_keys.sort_by_key(|(dev, _)| *dev);

        if !device_keys.is_empty() {
            let mut per_device_wire = Vec::with_capacity(device_keys.len());
            let mut target_devices = Vec::with_capacity(device_keys.len());
            for (dev, key) in device_keys {
                let wire_b64 = self.e2ee.encrypt_wire_b64(&key, plaintext.as_bytes())?;
                if let Some(sess) = self.e2ee.sessions.get(&key) {
                    self.storage
                        .save_e2ee_session(&key, &sess.to_proto_bytes())?;
                }
                per_device_wire.push((dev, wire_b64));
                target_devices.push(dev);
            }
            let primary_wire = per_device_wire[0].1.clone();
            self.e2ee_conv_states
                .insert(conv_id.to_string(), E2eeConvState::Established);
            return Ok(Some(PreparedE2eeWire {
                wire_b64: primary_wire,
                per_device_wire,
                is_group_e2ee: false,
                target_devices,
            }));
        }

        if !self.e2ee.sessions.contains_key(conv_id) {
            if self.is_demo_mode() {
                let peer = E2eeEngine::new(conv_id);
                self.e2ee
                    .establish_session(conv_id, &peer.public_bundle(Some(1)))?;
            } else {
                self.e2ee_conv_states
                    .insert(conv_id.to_string(), E2eeConvState::PendingHandshake);
                bail!(
                    "Phiên E2EE với {conv_id} chưa sẵn sàng (đang chờ PreKeyBundle từ máy chủ) — từ chối gửi bản rõ"
                );
            }
        }

        let wire_b64 = self.e2ee.encrypt_wire_b64(conv_id, plaintext.as_bytes())?;
        if let Some(sess) = self.e2ee.sessions.get(conv_id) {
            self.storage
                .save_e2ee_session(conv_id, &sess.to_proto_bytes())?;
        }
        self.e2ee_conv_states
            .insert(conv_id.to_string(), E2eeConvState::Established);
        Ok(Some(PreparedE2eeWire {
            wire_b64: wire_b64.clone(),
            per_device_wire: vec![(DEVICE_MOBILE, wire_b64)],
            is_group_e2ee: false,
            target_devices: vec![DEVICE_MOBILE],
        }))
    }

    /// Decrypt an incoming 1:1 Zalo E2EE wire frame (`Base64([0x01|0x03] || signal_bytes)`),
    /// deduplicate via `e2ee_hash`, cache in `e2ee_deciphered`, persist ratcheted session & consumed OPK,
    /// and ingest the decrypted `Message`.
    pub fn decrypt_incoming_e2ee_1_1(
        &mut self,
        from_uid: &str,
        device_id: u32,
        wire_b64: &str,
    ) -> Result<Message> {
        self.decrypt_incoming_e2ee_1_1_with_meta(from_uid, device_id, wire_b64, None, None, None)
    }

    pub fn decrypt_incoming_e2ee_1_1_with_meta(
        &mut self,
        from_uid: &str,
        device_id: u32,
        wire_b64: &str,
        msg_id: Option<&str>,
        ts_ms: Option<i64>,
        sender_name: Option<&str>,
    ) -> Result<Message> {
        let trimmed_wire = wire_b64.trim();
        let hash = sha256_hex(format!("e2ee:1:1:{from_uid}:{device_id}:{trimmed_wire}").as_bytes());
        let effective_msg_id = msg_id
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("e2ee_{}", &hash[..16]));
        let now = ts_ms.unwrap_or_else(|| Utc::now().timestamp_millis());
        let resolved_sender = sender_name
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| self.display_name_for_uid(from_uid));

        if self.storage.has_e2ee_hash(&hash)? {
            if let Ok(Some(existing)) = self.storage.get_message_by_id(&effective_msg_id) {
                return Ok(existing);
            }
            let cached_pt = self
                .storage
                .load_e2ee_deciphered(&effective_msg_id)?
                .or(self.storage.load_e2ee_deciphered(&format!("h:{hash}"))?)
                .unwrap_or_default();
            return Ok(Message {
                msg_id: effective_msg_id,
                cli_msg_id: format!("e2ee_cli_{now}"),
                conv_id: from_uid.to_string(),
                from_uid: from_uid.to_string(),
                sender_name: resolved_sender,
                msg_type: msg_type::TEXT,
                content: cached_pt,
                timestamp_ms: now,
                status: msg_type::STATUS_DELIVERED,
                is_outgoing: false,
                is_recalled: false,
                is_starred: false,
                is_pinned: false,
                e2ee_status: msg_type::E2EE,
                quote: None,
                mentions: vec![],
                reactions: vec![],
                attachment: None,
                poll: None,
                sticker_id: None,
                ttl_secs: 0,
            });
        }

        let dev_key = peer_device_key(from_uid, device_id);
        let session_key = if self.e2ee.sessions.contains_key(&dev_key) {
            dev_key
        } else if self.e2ee.sessions.contains_key(from_uid) || device_id == 0 {
            from_uid.to_string()
        } else {
            dev_key
        };

        let prekey_ids_before: Vec<u32> = self.e2ee.pre_keys.keys().copied().collect();
        let pt_bytes = self
            .e2ee
            .decrypt_wire_b64(&session_key, trimmed_wire)
            .with_context(|| format!("decrypt 1:1 E2EE message from {from_uid}.{device_id}"))?;
        let plaintext = String::from_utf8_lossy(&pt_bytes).into_owned();

        let local_uid = self.e2ee.local_uid.clone();
        for pk_id in prekey_ids_before {
            if !self.e2ee.pre_keys.contains_key(&pk_id) {
                let _ = self.storage.delete_e2ee_prekey(&local_uid, pk_id);
            }
        }
        if let Some(sess) = self.e2ee.sessions.get(&session_key) {
            self.storage
                .save_e2ee_session(&session_key, &sess.to_proto_bytes())?;
        }

        self.storage.record_e2ee_hash(&hash, &effective_msg_id)?;
        self.storage
            .save_e2ee_deciphered(&effective_msg_id, from_uid, &plaintext)?;
        self.storage
            .save_e2ee_deciphered(&format!("h:{hash}"), from_uid, &plaintext)?;

        self.e2ee_conv_states
            .insert(from_uid.to_string(), E2eeConvState::Established);
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == from_uid) {
            if !c.e2ee_enabled {
                c.e2ee_enabled = true;
                let _ = self.storage.upsert_conversation(c);
            }
        }

        let msg = Message {
            msg_id: effective_msg_id,
            cli_msg_id: format!("e2ee_cli_{now}"),
            conv_id: from_uid.to_string(),
            from_uid: from_uid.to_string(),
            sender_name: resolved_sender,
            msg_type: msg_type::TEXT,
            content: plaintext,
            timestamp_ms: now,
            status: msg_type::STATUS_DELIVERED,
            is_outgoing: false,
            is_recalled: false,
            is_starred: false,
            is_pinned: false,
            e2ee_status: msg_type::E2EE,
            quote: None,
            mentions: vec![],
            reactions: vec![],
            attachment: None,
            poll: None,
            sticker_id: None,
            ttl_secs: 0,
        };

        self.ingest_incoming_message(msg.clone())?;
        self.refresh_perf_metrics();
        Ok(msg)
    }

    /// Decrypt an incoming Group Zalo E2EE wire frame (`Base64([0x04] || sender_key_msg)`),
    /// deduplicate via `e2ee_hash`, cache in `e2ee_deciphered`, persist updated SenderKey state,
    /// and ingest the decrypted `Message`.
    pub fn decrypt_incoming_e2ee_group(
        &mut self,
        group_id: &str,
        sender_uid: &str,
        wire_b64: &str,
    ) -> Result<Message> {
        self.decrypt_incoming_e2ee_group_with_meta(group_id, sender_uid, wire_b64, None, None, None)
    }

    pub fn decrypt_incoming_e2ee_group_with_meta(
        &mut self,
        group_id: &str,
        sender_uid: &str,
        wire_b64: &str,
        msg_id: Option<&str>,
        ts_ms: Option<i64>,
        sender_name: Option<&str>,
    ) -> Result<Message> {
        let trimmed_wire = wire_b64.trim();
        let norm_gid = self.resolve_group_conv_id(group_id);
        let hash =
            sha256_hex(format!("e2ee:grp:{norm_gid}:{sender_uid}:{trimmed_wire}").as_bytes());
        let effective_msg_id = msg_id
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("e2ee_g_{}", &hash[..16]));
        let now = ts_ms.unwrap_or_else(|| Utc::now().timestamp_millis());
        let my_uid = self.current_uid();
        let is_outgoing = sender_uid == my_uid || sender_uid == "0";
        let resolved_sender = sender_name
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| self.display_name_for_uid(sender_uid));

        if self.storage.has_e2ee_hash(&hash)? {
            if let Ok(Some(existing)) = self.storage.get_message_by_id(&effective_msg_id) {
                return Ok(existing);
            }
            let cached_pt = self
                .storage
                .load_e2ee_deciphered(&effective_msg_id)?
                .or(self.storage.load_e2ee_deciphered(&format!("h:{hash}"))?)
                .unwrap_or_default();
            return Ok(Message {
                msg_id: effective_msg_id,
                cli_msg_id: format!("e2ee_gcli_{now}"),
                conv_id: norm_gid,
                from_uid: sender_uid.to_string(),
                sender_name: resolved_sender,
                msg_type: msg_type::TEXT,
                content: cached_pt,
                timestamp_ms: now,
                status: msg_type::STATUS_DELIVERED,
                is_outgoing,
                is_recalled: false,
                is_starred: false,
                is_pinned: false,
                e2ee_status: msg_type::E2EE,
                quote: None,
                mentions: vec![],
                reactions: vec![],
                attachment: None,
                poll: None,
                sticker_id: None,
                ttl_secs: 0,
            });
        }

        let candidates = [
            format!("{norm_gid}:{sender_uid}"),
            format!("{group_id}:{sender_uid}"),
            norm_gid.clone(),
            group_id.to_string(),
        ];
        let record_key = candidates
            .iter()
            .find(|k| {
                self.e2ee.group_records.contains_key(k.as_str())
                    || self.e2ee.group_keys.contains_key(k.as_str())
            })
            .cloned()
            .ok_or_else(|| {
                anyhow!("no group sender key registered for group={norm_gid}, sender={sender_uid}")
            })?;

        let pt_bytes = self
            .e2ee
            .decrypt_group_wire_b64(&record_key, trimmed_wire)
            .with_context(|| format!("decrypt group E2EE message for {norm_gid}/{sender_uid}"))?;
        let plaintext = String::from_utf8_lossy(&pt_bytes).into_owned();

        if let Some(rec) = self.e2ee.group_records.get(&record_key) {
            self.storage
                .save_e2ee_group(&record_key, &rec.to_proto_bytes())?;
        }
        self.storage.record_e2ee_hash(&hash, &effective_msg_id)?;
        self.storage
            .save_e2ee_deciphered(&effective_msg_id, &norm_gid, &plaintext)?;
        self.storage
            .save_e2ee_deciphered(&format!("h:{hash}"), &norm_gid, &plaintext)?;

        self.e2ee_conv_states
            .insert(norm_gid.clone(), E2eeConvState::Established);
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == norm_gid) {
            if !c.e2ee_enabled {
                c.e2ee_enabled = true;
                let _ = self.storage.upsert_conversation(c);
            }
        }

        let msg = Message {
            msg_id: effective_msg_id,
            cli_msg_id: format!("e2ee_gcli_{now}"),
            conv_id: norm_gid,
            from_uid: sender_uid.to_string(),
            sender_name: resolved_sender,
            msg_type: msg_type::TEXT,
            content: plaintext,
            timestamp_ms: now,
            status: msg_type::STATUS_DELIVERED,
            is_outgoing,
            is_recalled: false,
            is_starred: false,
            is_pinned: false,
            e2ee_status: msg_type::E2EE,
            quote: None,
            mentions: vec![],
            reactions: vec![],
            attachment: None,
            poll: None,
            sticker_id: None,
            ttl_secs: 0,
        };

        self.ingest_incoming_message(msg.clone())?;
        self.refresh_perf_metrics();
        Ok(msg)
    }

    fn resolve_group_conv_id(&self, raw: &str) -> String {
        if self.conversations.iter().any(|c| c.id == raw)
            || self.groups.iter().any(|g| g.group_id == raw)
            || raw.starts_with(limits::GROUPID_PREFIX)
        {
            raw.to_string()
        } else {
            format!("{}{raw}", limits::GROUPID_PREFIX)
        }
    }

    /// Submit our own local Signal PreKeyBundle (`WS 540`, `subCmd=0`) over the active WebSocket
    /// matching Zalo PC's nested `{ reqId, data: { delSS, key: { deviceId, preKey, opKeys } } }` shape.
    pub fn submit_local_e2ee_bundle(&self) -> bool {
        let Some(ref handle) = self.socket_handle else {
            return false;
        };
        let ik_33 = zalo_e2ee::encode_djb_public_key(&self.e2ee.identity.dh_identity.public);
        let spk_33 = zalo_e2ee::encode_djb_public_key(&self.e2ee.signed_pre_key.public);
        let mut prekeys: Vec<(u32, &DhKeyPair)> =
            self.e2ee.pre_keys.iter().map(|(&id, kp)| (id, kp)).collect();
        prekeys.sort_by_key(|(id, _)| *id);
        let op_keys: Vec<Value> = prekeys
            .into_iter()
            .take(20)
            .map(|(pk_id, kp)| {
                json!({
                    "id": pk_id,
                    "key": B64.encode(zalo_e2ee::encode_djb_public_key(&kp.public)),
                })
            })
            .collect();
        let req_id = handle.next_req_id();
        let payload = json!({
            "reqId": req_id,
            "data": {
                "delSS": 0,
                "key": {
                    "deviceId": DEVICE_PC,
                    "preKey": {
                        "iKey": {
                            "id": self.e2ee.identity.registration_id,
                            "key": B64.encode(ik_33),
                        },
                        "spKey": {
                            "id": self.e2ee.signed_pre_key_id,
                            "key": B64.encode(spk_33),
                        },
                        "signature": B64.encode(self.e2ee.signed_pre_key_sig),
                    },
                    "opKeys": op_keys,
                },
            },
        });
        handle
            .send_e2ee_cmd(signal_cmd::E2EE_SUBMIT_BUNDLE, 0, payload)
            .is_ok()
    }

    /// Toggle E2EE on `conv_id`.
    /// - In `--demo` mode: bootstraps local peer session (1:1) or group sender key cleanly.
    /// - In live mode: NEVER fabricates a fake peer keypair; marks `PendingHandshake` if peer bundle
    ///   is not yet cached and queues WS `581`/`541` (or `561` for group sender key distribution, or `580` on disable).
    pub fn toggle_conv_e2ee(&mut self, conv_id: &str) {
        let is_demo = self.is_demo_mode();
        let Some((new_enabled, is_group)) = self
            .conversations
            .iter_mut()
            .find(|c| c.id == conv_id)
            .map(|c| {
                c.e2ee_enabled = !c.e2ee_enabled;
                (c.e2ee_enabled, c.is_group)
            })
        else {
            return;
        };

        if new_enabled {
            if is_group {
                let dist_bytes = if !self.e2ee.group_records.contains_key(conv_id)
                    && !self.e2ee.group_keys.contains_key(conv_id)
                {
                    self.create_group_session(conv_id).ok()
                } else {
                    self.e2ee
                        .group_records
                        .get(conv_id)
                        .and_then(|r| r.states.first().map(|s| s.distribution_bytes()))
                        .or_else(|| self.e2ee.group_keys.get(conv_id).map(|s| s.distribution_bytes()))
                };
                self.e2ee_conv_states
                    .insert(conv_id.to_string(), E2eeConvState::Established);
                if !is_demo {
                    if let Some(ref handle) = self.socket_handle {
                        let grid = conv_id.trim_start_matches(limits::GROUPID_PREFIX);
                        let _ = handle.send_e2ee_cmd(
                            signal_cmd::E2EE_ENABLE,
                            1,
                            json!({ "grid": grid, "isGroup": true }),
                        );
                        if let Some(dist) = dist_bytes {
                            let sender_uid = self
                                .session
                                .as_ref()
                                .map(|s| s.uid.as_str())
                                .unwrap_or(&self.e2ee.local_uid);
                            let _ = handle.send_e2ee_cmd(
                                signal_cmd::E2EE_INIT_SESSION_GROUP,
                                1,
                                json!({
                                    "grid": grid,
                                    "senderUid": sender_uid,
                                    "deviceId": DEVICE_PC,
                                    "senderKeyDistribution": B64.encode(&dist),
                                }),
                            );
                        }
                    }
                }
            } else if is_demo {
                if !self.has_e2ee_session_for(conv_id) {
                    let peer = E2eeEngine::new(conv_id);
                    let _ = self
                        .e2ee
                        .establish_session(conv_id, &peer.public_bundle(Some(1)));
                    if let Some(s) = self.e2ee.sessions.get(conv_id) {
                        let _ = self.storage.save_e2ee_session(conv_id, &s.to_proto_bytes());
                    }
                }
                self.e2ee_conv_states
                    .insert(conv_id.to_string(), E2eeConvState::Established);
            } else if self.has_e2ee_session_for(conv_id) {
                self.e2ee_conv_states
                    .insert(conv_id.to_string(), E2eeConvState::Established);
                if let Some(ref handle) = self.socket_handle {
                    let _ = handle.send_e2ee_cmd(
                        signal_cmd::E2EE_ENABLE,
                        1,
                        json!({ "uid": conv_id }),
                    );
                }
            } else {
                self.e2ee_conv_states
                    .insert(conv_id.to_string(), E2eeConvState::PendingHandshake);
                if let Some(ref handle) = self.socket_handle {
                    let _ = handle.send_e2ee_cmd(
                        signal_cmd::E2EE_ENABLE,
                        1,
                        json!({ "uid": conv_id }),
                    );
                    let _ = handle.send_frame(WireFrame::with_sub_cmd(
                        signal_cmd::E2EE_GET_BUNDLE,
                        1,
                        json!({ "uid": conv_id }),
                    ));
                }
            }
        } else {
            self.e2ee_conv_states
                .insert(conv_id.to_string(), E2eeConvState::Disabled);
            if !is_demo {
                if let Some(ref handle) = self.socket_handle {
                    let payload = if is_group {
                        json!({ "grid": conv_id.trim_start_matches(limits::GROUPID_PREFIX), "isGroup": true })
                    } else {
                        json!({ "uid": conv_id })
                    };
                    let _ = handle.send_e2ee_cmd(signal_cmd::E2EE_DISABLE, 1, payload);
                }
            }
        }

        if let Some(c) = self.conversations.iter().find(|c| c.id == conv_id) {
            let _ = self.storage.upsert_conversation(c);
        }
        self.refresh_perf_metrics();
    }

    /// Dispatch inbound WebSocket `RealtimeEvent::E2eeFrame` (`551`, `552`, `541`, `580`, `581`, `582`).
    pub fn handle_e2ee_frame(&mut self, cmd: u16, _sub_cmd: u8, data: &Value) {
        match cmd as i32 {
            signal_cmd::E2EE_RECEIVE_ONEONE => {
                let items: Vec<&Value> = if let Some(arr) = data.get("msgs").and_then(|v| v.as_array())
                {
                    arr.iter().collect()
                } else {
                    vec![data]
                };
                for item in items {
                    let from_uid = [
                        json_id_str(&item["uidFrom"]),
                        json_id_str(&item["fromUid"]),
                        json_id_str(&item["senderId"]),
                    ]
                    .into_iter()
                    .find(|s| !s.is_empty())
                    .unwrap_or_default();
                    let wire_b64 = item["content"]
                        .as_str()
                        .or_else(|| item["message"].as_str())
                        .or_else(|| item["ciphertext"].as_str())
                        .or_else(|| item["msg"].as_str())
                        .unwrap_or_default();
                    if from_uid.is_empty() || wire_b64.is_empty() {
                        continue;
                    }
                    let device_id = json_u32(&item["fromDeviceId"])
                        .or_else(|| json_u32(&item["deviceId"]))
                        .or_else(|| json_u32(&item["senderDeviceId"]))
                        .unwrap_or(0);
                    let msg_id = [
                        json_id_str(&item["msgId"]),
                        json_id_str(&item["globalMsgId"]),
                    ]
                    .into_iter()
                    .find(|s| !s.is_empty());
                    let ts_ms = json_i64(&item["ts"]);
                    let dname = item["dName"].as_str();
                    if let Err(e) = self.decrypt_incoming_e2ee_1_1_with_meta(
                        &from_uid,
                        device_id,
                        wire_b64,
                        msg_id.as_deref(),
                        ts_ms,
                        dname,
                    ) {
                        tracing::warn!("Failed decrypting E2EE 551 from {from_uid}.{device_id}: {e}");
                    }
                }
            }
            signal_cmd::E2EE_RECEIVE_GROUP => {
                let items: Vec<&Value> = if let Some(arr) = data
                    .get("groupMsgs")
                    .or_else(|| data.get("msgs"))
                    .and_then(|v| v.as_array())
                {
                    arr.iter().collect()
                } else {
                    vec![data]
                };
                for item in items {
                    let group_id = [
                        json_id_str(&item["grid"]),
                        json_id_str(&item["groupId"]),
                        json_id_str(&item["idTo"]),
                    ]
                    .into_iter()
                    .find(|s| !s.is_empty())
                    .unwrap_or_default();
                    let sender_uid = [
                        json_id_str(&item["uidFrom"]),
                        json_id_str(&item["fromUid"]),
                        json_id_str(&item["senderId"]),
                    ]
                    .into_iter()
                    .find(|s| !s.is_empty())
                    .unwrap_or_default();
                    let wire_b64 = item["content"]
                        .as_str()
                        .or_else(|| item["message"].as_str())
                        .or_else(|| item["ciphertext"].as_str())
                        .or_else(|| item["msg"].as_str())
                        .unwrap_or_default();
                    if group_id.is_empty() || sender_uid.is_empty() || wire_b64.is_empty() {
                        continue;
                    }
                    let msg_id = [
                        json_id_str(&item["msgId"]),
                        json_id_str(&item["globalMsgId"]),
                    ]
                    .into_iter()
                    .find(|s| !s.is_empty());
                    let ts_ms = json_i64(&item["ts"]);
                    let dname = item["dName"].as_str();
                    if let Err(e) = self.decrypt_incoming_e2ee_group_with_meta(
                        &group_id,
                        &sender_uid,
                        wire_b64,
                        msg_id.as_deref(),
                        ts_ms,
                        dname,
                    ) {
                        tracing::warn!(
                            "Failed decrypting E2EE 552 for group={group_id}, sender={sender_uid}: {e}"
                        );
                    }
                }
            }
            signal_cmd::E2EE_GET_BUNDLE => {
                let bundles: Vec<&Value> = if let Some(arr) = data
                    .get("bundles")
                    .or_else(|| data.get("devices"))
                    .and_then(|v| v.as_array())
                {
                    arr.iter().collect()
                } else {
                    vec![data]
                };
                let outer_uid = [
                    json_id_str(&data["uid"]),
                    json_id_str(&data["userId"]),
                    json_id_str(&data["threadId"]),
                ]
                .into_iter()
                .find(|s| !s.is_empty())
                .unwrap_or_default();
                let mut device_ids: Vec<u32> = Vec::new();
                for item in bundles {
                    let uid = [
                        json_id_str(&item["uid"]),
                        json_id_str(&item["userId"]),
                        outer_uid.clone(),
                    ]
                    .into_iter()
                    .find(|s| !s.is_empty())
                    .unwrap_or_default();
                    if uid.is_empty() {
                        continue;
                    }
                    let Some(ik) = decode_b64_key(&item["identityKey"]) else {
                        continue;
                    };
                    let Some(spk) = decode_b64_key(&item["signedPreKey"]) else {
                        continue;
                    };
                    let Some(spk_sig) = decode_b64_key(
                        item.get("signedPreKeySignature")
                            .or_else(|| item.get("signature"))
                            .unwrap_or(&Value::Null),
                    ) else {
                        continue;
                    };
                    let reg_id = json_u32(&item["registrationId"]).unwrap_or(1);
                    let spk_id = json_u32(&item["signedPreKeyId"]).unwrap_or(1);
                    let pk_id = json_u32(&item["preKeyId"]);
                    let pk = decode_b64_key(&item["preKey"]);
                    let device_id = json_u32(&item["deviceId"]);

                    if let Ok(bundle) = PreKeyBundle::from_wire_keys(
                        reg_id,
                        &ik,
                        spk_id,
                        &spk,
                        spk_sig,
                        pk_id,
                        pk.as_deref(),
                    ) {
                        let session_key = match device_id {
                            Some(dev) if dev > 0 => {
                                device_ids.push(dev);
                                peer_device_key(&uid, dev)
                            }
                            Some(dev) => {
                                device_ids.push(dev);
                                uid.clone()
                            }
                            None => uid.clone(),
                        };
                        if self.e2ee.establish_session(&session_key, &bundle).is_ok() {
                            if let Some(sess) = self.e2ee.sessions.get(&session_key) {
                                let _ = self
                                    .storage
                                    .save_e2ee_session(&session_key, &sess.to_proto_bytes());
                            }
                            self.e2ee_conv_states
                                .insert(uid.clone(), E2eeConvState::Established);
                            if let Some(c) = self.conversations.iter_mut().find(|c| c.id == uid) {
                                c.e2ee_enabled = true;
                                let _ = self.storage.upsert_conversation(c);
                            }
                        }
                    }
                }
                if !outer_uid.is_empty() && !device_ids.is_empty() {
                    if let Ok(json_s) = serde_json::to_string(&device_ids) {
                        let _ = self.storage.save_device_list(&outer_uid, &json_s);
                    }
                }
                self.refresh_perf_metrics();
            }
            signal_cmd::E2EE_INIT_SESSION_GROUP | signal_cmd::RECEIVE_GROUP_OFFLINE => {
                let items: Vec<&Value> = if let Some(arr) = data
                    .get("sessions")
                    .or_else(|| data.get("distributions"))
                    .or_else(|| data.get("groupMsgs"))
                    .and_then(|v| v.as_array())
                {
                    arr.iter().collect()
                } else {
                    vec![data]
                };
                for item in items {
                    let raw_gid = [
                        json_id_str(&item["grid"]),
                        json_id_str(&item["groupId"]),
                        json_id_str(&item["idTo"]),
                        json_id_str(&data["grid"]),
                    ]
                    .into_iter()
                    .find(|s| !s.is_empty())
                    .unwrap_or_default();
                    let sender_uid = [
                        json_id_str(&item["senderUid"]),
                        json_id_str(&item["uidFrom"]),
                        json_id_str(&item["fromUid"]),
                        json_id_str(&item["uid"]),
                    ]
                    .into_iter()
                    .find(|s| !s.is_empty())
                    .unwrap_or_default();
                    let dist_b64 = item["senderKeyDistribution"]
                        .as_str()
                        .or_else(|| item["distribution"].as_str())
                        .or_else(|| item["session"].as_str())
                        .or_else(|| item["message"].as_str())
                        .unwrap_or_default();
                    if raw_gid.is_empty() || sender_uid.is_empty() || dist_b64.is_empty() {
                        continue;
                    }
                    if let Ok(dist_bytes) = B64.decode(dist_b64.trim()) {
                        let gid = self.resolve_group_conv_id(&raw_gid);
                        if let Err(e) =
                            self.ingest_group_sender_key_distribution(&gid, &sender_uid, &dist_bytes)
                        {
                            tracing::warn!(
                                "Failed ingesting group SenderKeyDistribution for {gid}/{sender_uid}: {e}"
                            );
                        }
                    }
                }
                self.refresh_perf_metrics();
            }
            signal_cmd::E2EE_ENABLE => {
                if let Some(cid) = self.extract_e2ee_target_conv_id(data) {
                    if let Some(c) = self.conversations.iter_mut().find(|c| c.id == cid) {
                        c.e2ee_enabled = true;
                        let _ = self.storage.upsert_conversation(c);
                    }
                    let state = if self.has_e2ee_session_for(&cid) {
                        E2eeConvState::Established
                    } else {
                        E2eeConvState::PendingHandshake
                    };
                    self.e2ee_conv_states.insert(cid, state);
                }
            }
            signal_cmd::E2EE_DISABLE | signal_cmd::E2EE_DOWNGRADE_GROUP => {
                if let Some(cid) = self.extract_e2ee_target_conv_id(data) {
                    if let Some(c) = self.conversations.iter_mut().find(|c| c.id == cid) {
                        c.e2ee_enabled = false;
                        let _ = self.storage.upsert_conversation(c);
                    }
                    self.e2ee_conv_states.insert(cid, E2eeConvState::Disabled);
                }
            }
            _ => {}
        }
    }

    fn extract_e2ee_target_conv_id(&self, data: &Value) -> Option<String> {
        let gid = [json_id_str(&data["grid"]), json_id_str(&data["groupId"])]
            .into_iter()
            .find(|s| !s.is_empty());
        if let Some(g) = gid {
            return Some(self.resolve_group_conv_id(&g));
        }
        [
            json_id_str(&data["convId"]),
            json_id_str(&data["threadId"]),
            json_id_str(&data["uid"]),
            json_id_str(&data["userId"]),
        ]
        .into_iter()
        .find(|s| !s.is_empty())
    }
}
