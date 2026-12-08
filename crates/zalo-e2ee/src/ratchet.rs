//! Signal Protocol v3 cryptographic core: X3DH, Double Ratchet, Group Sender Keys, Safety Numbers.
//! Wire-interoperable with Zalo PC 26.11.12 (`libsignal-protocol.static.js` & Group SenderKey cipher).

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes::Aes256;
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use prost::Message as ProstMessage;
use rand::rngs::SysRng;
use rand::TryRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::collections::HashMap;

pub use crate::curve::{
    clamp_curve25519_private, curve25519_sign, curve25519_verify, decode_djb_public_key,
    encode_djb_public_key, normalize_djb_public_key, DhKeyPair, DJB_TYPE,
};
use crate::proto;

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const SIGNAL_VERSION_BYTE: u8 = 0x33; // Version 3 (current=3, min=3)
const MAC_LEN: usize = 8;
const SIGNATURE_LEN: usize = 64;
const MAX_SKIP: u32 = 2000;
const MAX_RECEIVER_CHAINS: usize = 10;
const MAX_PREVIOUS_SESSIONS: usize = 40;
const MAX_SENDER_KEY_MESSAGE_KEYS: usize = 2000;
const MAX_SENDER_KEY_STATES: usize = 5;

const INFO_ZALO_TEXT: &[u8] = b"ZaloText";
const INFO_ZALO_RATCHET: &[u8] = b"ZaloRatchet";
const INFO_ZALO_MESSAGE_KEYS: &[u8] = b"ZaloMessageKeys";
const INFO_ZALO_GROUP: &[u8] = b"ZaloGroup";

/// Zalo outer 1-byte ciphertext wire type tags.
pub const WIRE_TYPE_SIGNAL: u8 = 0x01;
pub const WIRE_TYPE_PREKEY: u8 = 0x03;
pub const WIRE_TYPE_SENDER_KEY: u8 = 0x04;

/// Zalo multi-device IDs used in `SignalProtocolAddress` (`"${uid}.${deviceId}"`).
pub const DEVICE_MOBILE: u32 = 0;
pub const DEVICE_WEB: u32 = 1;
pub const DEVICE_PC: u32 = 2;

/// Build a Zalo multi-device session address key matching `libsignal.SignalProtocolAddress.toString()`.
pub fn peer_device_key(uid: &str, device_id: u32) -> String {
    format!("{uid}.{device_id}")
}

/// Parse a Zalo multi-device session address key `"${uid}.${deviceId}"`.
pub fn parse_peer_device_key(key: &str) -> Option<(&str, u32)> {
    let (uid, dev) = key.rsplit_once('.')?;
    let device_id = dev.parse::<u32>().ok()?;
    Some((uid, device_id))
}

#[inline]
fn is_supported_version(version_byte: u8) -> bool {
    (version_byte >> 4) >= 3 && (version_byte & 0x0f) <= 3
}

/// Local Curve25519 identity keypair + registration ID (single Curve25519 key used for both X3DH and signatures).
#[derive(Clone, Serialize, Deserialize)]
pub struct LocalIdentity {
    pub registration_id: u32,
    pub dh_identity: DhKeyPair,
}

impl LocalIdentity {
    pub fn generate() -> Self {
        let mut rng = SysRng;
        let reg_id = (rng.try_next_u32().expect("OS CSPRNG failure") & 0x3FFF).max(1);
        let dh_identity = DhKeyPair::generate();
        Self {
            registration_id: reg_id,
            dh_identity,
        }
    }

    pub fn from_seed(seed_32: [u8; 32], registration_id: u32) -> Self {
        Self {
            registration_id,
            dh_identity: DhKeyPair::from_private(seed_32),
        }
    }

    pub fn public_key_33(&self) -> [u8; 33] {
        self.dh_identity.public_key_33()
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        curve25519_sign(&self.dh_identity.private, msg)
    }

    pub fn verify(identity_public: &[u8], msg: &[u8], sig: &[u8; 64]) -> bool {
        curve25519_verify(identity_public, msg, sig)
    }
}

/// Public PreKey Bundle advertised by a peer to establish an X3DH session.
#[derive(Clone, Serialize, Deserialize)]
pub struct PreKeyBundle {
    pub registration_id: u32,
    pub identity_key: [u8; 32],
    pub signed_pre_key_id: u32,
    pub signed_pre_key: [u8; 32],
    pub signed_pre_key_signature: Vec<u8>,
    pub pre_key_id: Option<u32>,
    pub pre_key: Option<[u8; 32]>,
}

impl PreKeyBundle {
    /// Construct a `PreKeyBundle` from wire public keys (accepts 33-byte `0x05`-prefixed or 32-byte raw keys).
    pub fn from_wire_keys(
        registration_id: u32,
        identity_key: &[u8],
        signed_pre_key_id: u32,
        signed_pre_key: &[u8],
        signed_pre_key_signature: Vec<u8>,
        pre_key_id: Option<u32>,
        pre_key: Option<&[u8]>,
    ) -> Result<Self> {
        let identity_key = decode_djb_public_key(identity_key).context("decode identity_key")?;
        let signed_pre_key =
            decode_djb_public_key(signed_pre_key).context("decode signed_pre_key")?;
        let pre_key = pre_key
            .map(|pk| decode_djb_public_key(pk).context("decode pre_key"))
            .transpose()?;
        Ok(Self {
            registration_id,
            identity_key,
            signed_pre_key_id,
            signed_pre_key,
            signed_pre_key_signature,
            pre_key_id,
            pre_key,
        })
    }

    pub fn identity_key_33(&self) -> [u8; 33] {
        encode_djb_public_key(&self.identity_key)
    }

    pub fn signed_pre_key_33(&self) -> [u8; 33] {
        encode_djb_public_key(&self.signed_pre_key)
    }

    pub fn pre_key_33(&self) -> Option<[u8; 33]> {
        self.pre_key.as_ref().map(encode_djb_public_key)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DerivedMessageKeys {
    pub cipher_key: [u8; 32],
    pub mac_key: [u8; 32],
    pub iv: [u8; 16],
    #[serde(default)]
    pub msg_seed: Option<[u8; 32]>,
}

fn hkdf_derive(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    hk.expand(info, out)
        .map_err(|_| anyhow!("HKDF expand failed"))
}

fn kdf_root(root_key: &[u8; 32], dh_out: &[u8; 32]) -> Result<([u8; 32], [u8; 32])> {
    let mut okm = [0u8; 64];
    hkdf_derive(root_key, dh_out, INFO_ZALO_RATCHET, &mut okm)?;
    let mut new_rk = [0u8; 32];
    let mut new_ck = [0u8; 32];
    new_rk.copy_from_slice(&okm[..32]);
    new_ck.copy_from_slice(&okm[32..64]);
    Ok((new_rk, new_ck))
}

fn derive_message_keys_from_seed(msg_seed: &[u8; 32]) -> Result<DerivedMessageKeys> {
    let mut okm = [0u8; 80];
    hkdf_derive(&[0u8; 32], msg_seed, INFO_ZALO_MESSAGE_KEYS, &mut okm)?;
    let mut cipher_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    let mut iv = [0u8; 16];
    cipher_key.copy_from_slice(&okm[..32]);
    mac_key.copy_from_slice(&okm[32..64]);
    iv.copy_from_slice(&okm[64..80]);
    Ok(DerivedMessageKeys {
        cipher_key,
        mac_key,
        iv,
        msg_seed: Some(*msg_seed),
    })
}

fn kdf_chain(chain_key: &[u8; 32]) -> Result<([u8; 32], DerivedMessageKeys)> {
    let mut mac_msg = <HmacSha256 as Mac>::new_from_slice(chain_key)?;
    mac_msg.update(&[0x01]);
    let msg_seed_bytes = mac_msg.finalize().into_bytes();
    let mut msg_seed = [0u8; 32];
    msg_seed.copy_from_slice(&msg_seed_bytes);

    let mut mac_next = <HmacSha256 as Mac>::new_from_slice(chain_key)?;
    mac_next.update(&[0x02]);
    let next_ck_bytes = mac_next.finalize().into_bytes();
    let mut next_ck = [0u8; 32];
    next_ck.copy_from_slice(&next_ck_bytes);

    let msg_keys = derive_message_keys_from_seed(&msg_seed)?;
    Ok((next_ck, msg_keys))
}

/// Compute 8-byte SignalMessage MAC over `sender_ik_33B || receiver_ik_33B || 0x33 || proto_bytes`.
fn compute_signal_mac(
    mac_key: &[u8; 32],
    sender_ik: &[u8; 32],
    receiver_ik: &[u8; 32],
    proto_bytes: &[u8],
) -> Result<[u8; MAC_LEN]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(mac_key)?;
    mac.update(&encode_djb_public_key(sender_ik));
    mac.update(&encode_djb_public_key(receiver_ik));
    mac.update(&[SIGNAL_VERSION_BYTE]);
    mac.update(proto_bytes);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&full[..MAC_LEN]);
    Ok(out)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RatchetChain {
    pub ratchet_pub: [u8; 32],
    pub ratchet_priv: Option<[u8; 32]>,
    pub chain_key: [u8; 32],
    pub index: u32,
    pub skipped_keys: HashMap<u32, DerivedMessageKeys>,
    #[serde(default)]
    pub closed: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RatchetSession {
    pub local_registration_id: u32,
    pub remote_registration_id: u32,
    pub local_identity_pub: [u8; 32],
    pub remote_identity_pub: [u8; 32],
    pub root_key: [u8; 32],
    pub previous_counter: u32,
    pub sender_chain: RatchetChain,
    pub receiver_chains: Vec<RatchetChain>,
    pub pending_pre_key: Option<(Option<u32>, u32, [u8; 32])>,
    #[serde(default)]
    pub alice_base_key: Option<[u8; 32]>,
    #[serde(default)]
    pub is_initiator: bool,
    #[serde(default)]
    pub last_remote_ephemeral_key: Option<[u8; 32]>,
    #[serde(default)]
    pub previous_sessions: Vec<RatchetSession>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CiphertextKind {
    SignalMessage,
    PreKeySignalMessage,
    SenderKeyMessage,
}

impl CiphertextKind {
    pub fn wire_type_byte(self) -> u8 {
        match self {
            CiphertextKind::SignalMessage => WIRE_TYPE_SIGNAL,
            CiphertextKind::PreKeySignalMessage => WIRE_TYPE_PREKEY,
            CiphertextKind::SenderKeyMessage => WIRE_TYPE_SENDER_KEY,
        }
    }

    pub fn from_wire_type_byte(byte: u8) -> Result<Self> {
        match byte {
            WIRE_TYPE_SIGNAL => Ok(CiphertextKind::SignalMessage),
            WIRE_TYPE_PREKEY => Ok(CiphertextKind::PreKeySignalMessage),
            WIRE_TYPE_SENDER_KEY => Ok(CiphertextKind::SenderKeyMessage),
            other => bail!("unsupported Zalo E2EE wire ciphertext type: 0x{other:02x}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub kind: CiphertextKind,
    pub bytes: Vec<u8>,
}

impl EncryptedEnvelope {
    /// Prefix payload with Zalo's outer 1-byte ciphertext type (`0x01`, `0x03`, or `0x04`).
    pub fn to_zalo_wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.bytes.len());
        out.push(self.kind.wire_type_byte());
        out.extend_from_slice(&self.bytes);
        out
    }

    /// Parse Zalo's outer 1-byte ciphertext type prefix (`0x01`, `0x03`, or `0x04`).
    pub fn from_zalo_wire_bytes(wire: &[u8]) -> Result<Self> {
        if wire.len() < 2 {
            bail!("Zalo E2EE wire payload too short");
        }
        let kind = CiphertextKind::from_wire_type_byte(wire[0])?;
        Ok(Self {
            kind,
            bytes: wire[1..].to_vec(),
        })
    }

    /// Encode with Zalo's outer 1-byte type tag into standard Base64.
    pub fn to_zalo_wire_b64(&self) -> String {
        BASE64_STANDARD.encode(self.to_zalo_wire_bytes())
    }

    /// Decode a Base64 Zalo E2EE wire payload into its typed `EncryptedEnvelope`.
    pub fn from_zalo_wire_b64(b64: &str) -> Result<Self> {
        let raw = BASE64_STANDARD
            .decode(b64.trim())
            .context("decode Zalo E2EE wire base64")?;
        Self::from_zalo_wire_bytes(&raw)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecryptFailureKind {
    DuplicateCounter,
    Other,
}

impl RatchetSession {
    /// Alice initializes an X3DH session from Bob's PreKeyBundle.
    pub fn init_alice(local: &LocalIdentity, bundle: &PreKeyBundle) -> Result<Self> {
        if bundle.signed_pre_key_signature.len() != SIGNATURE_LEN {
            bail!("invalid signed prekey signature length");
        }
        let mut sig = [0u8; SIGNATURE_LEN];
        sig.copy_from_slice(&bundle.signed_pre_key_signature);
        let ik_33 = encode_djb_public_key(&bundle.identity_key);
        let spk_33 = encode_djb_public_key(&bundle.signed_pre_key);
        if !curve25519_verify(&ik_33, &spk_33, &sig) {
            bail!("signed prekey signature verification failed");
        }

        let ephemeral = DhKeyPair::generate();
        let mut master_secret = Vec::with_capacity(32 * 5);
        master_secret.extend_from_slice(&[0xFFu8; 32]); // Signal v3 discontinuity bytes
        master_secret.extend_from_slice(&local.dh_identity.diffie_hellman(&bundle.signed_pre_key));
        master_secret.extend_from_slice(&ephemeral.diffie_hellman(&bundle.identity_key));
        master_secret.extend_from_slice(&ephemeral.diffie_hellman(&bundle.signed_pre_key));
        if let Some(opk) = &bundle.pre_key {
            master_secret.extend_from_slice(&ephemeral.diffie_hellman(opk));
        }

        let mut okm = [0u8; 64];
        hkdf_derive(&[0u8; 32], &master_secret, INFO_ZALO_TEXT, &mut okm)?;
        let mut initial_rk = [0u8; 32];
        initial_rk.copy_from_slice(&okm[..32]);

        // Alice immediately performs first sending DH ratchet against Bob's signed prekey
        let sending_ratchet = DhKeyPair::generate();
        let dh = sending_ratchet.diffie_hellman(&bundle.signed_pre_key);
        let (root_key, send_ck) = kdf_root(&initial_rk, &dh)?;

        Ok(Self {
            local_registration_id: local.registration_id,
            remote_registration_id: bundle.registration_id,
            local_identity_pub: local.dh_identity.public,
            remote_identity_pub: bundle.identity_key,
            root_key,
            previous_counter: 0,
            sender_chain: RatchetChain {
                ratchet_pub: sending_ratchet.public,
                ratchet_priv: Some(sending_ratchet.private),
                chain_key: send_ck,
                index: 0,
                skipped_keys: HashMap::new(),
                closed: false,
            },
            receiver_chains: Vec::new(),
            pending_pre_key: Some((
                bundle.pre_key_id,
                bundle.signed_pre_key_id,
                ephemeral.public,
            )),
            alice_base_key: Some(ephemeral.public),
            is_initiator: true,
            last_remote_ephemeral_key: Some(bundle.signed_pre_key),
            previous_sessions: Vec::new(),
        })
    }

    /// Bob initializes an X3DH session when receiving Alice's `PreKeySignalMessage`.
    pub fn init_bob(
        local: &LocalIdentity,
        signed_pre_key: &DhKeyPair,
        one_time_pre_key: Option<&DhKeyPair>,
        remote_reg_id: u32,
        remote_identity_pub: [u8; 32],
        alice_base_key: [u8; 32],
    ) -> Result<Self> {
        let mut master_secret = Vec::with_capacity(32 * 5);
        master_secret.extend_from_slice(&[0xFFu8; 32]);
        master_secret.extend_from_slice(&signed_pre_key.diffie_hellman(&remote_identity_pub));
        master_secret.extend_from_slice(&local.dh_identity.diffie_hellman(&alice_base_key));
        master_secret.extend_from_slice(&signed_pre_key.diffie_hellman(&alice_base_key));
        if let Some(opk) = one_time_pre_key {
            master_secret.extend_from_slice(&opk.diffie_hellman(&alice_base_key));
        }

        let mut okm = [0u8; 64];
        hkdf_derive(&[0u8; 32], &master_secret, INFO_ZALO_TEXT, &mut okm)?;
        let mut root_key = [0u8; 32];
        let mut chain_key = [0u8; 32];
        root_key.copy_from_slice(&okm[..32]);
        chain_key.copy_from_slice(&okm[32..64]);

        Ok(Self {
            local_registration_id: local.registration_id,
            remote_registration_id: remote_reg_id,
            local_identity_pub: local.dh_identity.public,
            remote_identity_pub,
            root_key,
            previous_counter: 0,
            sender_chain: RatchetChain {
                ratchet_pub: signed_pre_key.public,
                ratchet_priv: Some(signed_pre_key.private),
                chain_key,
                index: 0,
                skipped_keys: HashMap::new(),
                closed: false,
            },
            receiver_chains: Vec::new(),
            pending_pre_key: None,
            alice_base_key: Some(alice_base_key),
            is_initiator: false,
            last_remote_ephemeral_key: Some(alice_base_key),
            previous_sessions: Vec::new(),
        })
    }

    /// Encrypt a plaintext message into a `PreKeySignalMessage` (if unacknowledged) or `SignalMessage`.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<EncryptedEnvelope> {
        let (next_ck, msg_keys) = kdf_chain(&self.sender_chain.chain_key)?;
        let counter = self.sender_chain.index;
        self.sender_chain.chain_key = next_ck;
        self.sender_chain.index = counter + 1;

        let ct = Aes256CbcEnc::new((&msg_keys.cipher_key).into(), (&msg_keys.iv).into())
            .encrypt_padded_vec_mut::<Pkcs7>(plaintext);

        let sig_msg = proto::SignalMessage {
            ratchet_key: Some(encode_djb_public_key(&self.sender_chain.ratchet_pub).to_vec()),
            counter: Some(counter),
            previous_counter: Some(self.previous_counter),
            ciphertext: Some(ct),
        };

        let proto_bytes = sig_msg.encode_to_vec();
        let mac = compute_signal_mac(
            &msg_keys.mac_key,
            &self.local_identity_pub,
            &self.remote_identity_pub,
            &proto_bytes,
        )?;

        let mut body = Vec::with_capacity(1 + proto_bytes.len() + MAC_LEN);
        body.push(SIGNAL_VERSION_BYTE);
        body.extend_from_slice(&proto_bytes);
        body.extend_from_slice(&mac);

        if let Some((pre_key_id, signed_pre_key_id, base_key)) = self.pending_pre_key {
            let pk_msg = proto::PreKeySignalMessage {
                registration_id: Some(self.local_registration_id),
                pre_key_id,
                signed_pre_key_id: Some(signed_pre_key_id),
                base_key: Some(encode_djb_public_key(&base_key).to_vec()),
                identity_key: Some(encode_djb_public_key(&self.local_identity_pub).to_vec()),
                message: Some(body),
            };
            let mut out = Vec::with_capacity(1 + pk_msg.encoded_len());
            out.push(SIGNAL_VERSION_BYTE);
            pk_msg.encode(&mut out)?;
            Ok(EncryptedEnvelope {
                kind: CiphertextKind::PreKeySignalMessage,
                bytes: out,
            })
        } else {
            Ok(EncryptedEnvelope {
                kind: CiphertextKind::SignalMessage,
                bytes: body,
            })
        }
    }

    /// Decrypt an inbound `SignalMessage` (wire bytes `[version][proto][8-byte mac]`).
    pub fn decrypt_signal_message(&mut self, wire: &[u8]) -> Result<Vec<u8>> {
        self.decrypt_signal_message_inner(wire).map_err(|(_, err)| err)
    }

    fn decrypt_signal_message_inner(
        &mut self,
        wire: &[u8],
    ) -> std::result::Result<Vec<u8>, (DecryptFailureKind, anyhow::Error)> {
        if wire.len() < 1 + MAC_LEN || !is_supported_version(wire[0]) {
            return Err((
                DecryptFailureKind::Other,
                anyhow!("invalid SignalMessage framing or version"),
            ));
        }
        let body_end = wire.len() - MAC_LEN;
        let proto_bytes = &wire[1..body_end];
        let provided_mac = &wire[body_end..];
        let proto_msg = proto::SignalMessage::decode(proto_bytes)
            .context("decode SignalMessage")
            .map_err(|e| (DecryptFailureKind::Other, e))?;

        let rk_vec = proto_msg
            .ratchet_key
            .ok_or_else(|| (DecryptFailureKind::Other, anyhow!("missing ratchet_key")))?;
        let remote_ratchet_pub = decode_djb_public_key(&rk_vec)
            .context("invalid ratchet_key")
            .map_err(|e| (DecryptFailureKind::Other, e))?;
        let counter = proto_msg.counter.unwrap_or(0);
        let ciphertext = proto_msg
            .ciphertext
            .ok_or_else(|| (DecryptFailureKind::Other, anyhow!("missing ciphertext")))?;

        let mut candidate = self.clone_without_history();
        candidate.pending_pre_key = None;

        let chain_idx = if let Some(idx) = candidate
            .receiver_chains
            .iter()
            .position(|c| c.ratchet_pub == remote_ratchet_pub)
        {
            idx
        } else {
            candidate
                .dh_ratchet_step(&remote_ratchet_pub)
                .map_err(|e| (DecryptFailureKind::Other, e))?;
            candidate.receiver_chains.len() - 1
        };

        let msg_keys = {
            let chain = &mut candidate.receiver_chains[chain_idx];
            if let Some(skipped) = chain.skipped_keys.remove(&counter) {
                skipped
            } else if counter < chain.index {
                return Err((
                    DecryptFailureKind::DuplicateCounter,
                    anyhow!("duplicate or already-consumed message counter {counter}"),
                ));
            } else if chain.closed {
                return Err((
                    DecryptFailureKind::Other,
                    anyhow!("cannot advance closed receiver chain past counter {}", chain.index),
                ));
            } else {
                let gap = counter - chain.index;
                if gap > MAX_SKIP {
                    return Err((
                        DecryptFailureKind::Other,
                        anyhow!("message counter gap {gap} exceeds MAX_SKIP"),
                    ));
                }
                while chain.index < counter {
                    let (next_ck, mk) = kdf_chain(&chain.chain_key)
                        .map_err(|e| (DecryptFailureKind::Other, e))?;
                    chain.skipped_keys.insert(chain.index, mk);
                    chain.chain_key = next_ck;
                    chain.index += 1;
                }
                let (next_ck, mk) = kdf_chain(&chain.chain_key)
                    .map_err(|e| (DecryptFailureKind::Other, e))?;
                chain.chain_key = next_ck;
                chain.index += 1;
                mk
            }
        };

        let expected_mac = compute_signal_mac(
            &msg_keys.mac_key,
            &candidate.remote_identity_pub,
            &candidate.local_identity_pub,
            proto_bytes,
        )
        .map_err(|e| (DecryptFailureKind::Other, e))?;
        let mac_diff = expected_mac
            .iter()
            .zip(provided_mac.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if mac_diff != 0 {
            return Err((
                DecryptFailureKind::Other,
                anyhow!("SignalMessage MAC verification failed"),
            ));
        }

        let plaintext = Aes256CbcDec::new((&msg_keys.cipher_key).into(), (&msg_keys.iv).into())
            .decrypt_padded_vec_mut::<Pkcs7>(&ciphertext)
            .map_err(|e| {
                (
                    DecryptFailureKind::Other,
                    anyhow!("SignalMessage AES decrypt failed: {e:?}"),
                )
            })?;

        candidate.previous_sessions = std::mem::take(&mut self.previous_sessions);
        *self = candidate;
        Ok(plaintext)
    }

    fn clone_without_history(&self) -> Self {
        Self {
            local_registration_id: self.local_registration_id,
            remote_registration_id: self.remote_registration_id,
            local_identity_pub: self.local_identity_pub,
            remote_identity_pub: self.remote_identity_pub,
            root_key: self.root_key,
            previous_counter: self.previous_counter,
            sender_chain: self.sender_chain.clone(),
            receiver_chains: self.receiver_chains.clone(),
            pending_pre_key: self.pending_pre_key,
            alice_base_key: self.alice_base_key,
            is_initiator: self.is_initiator,
            last_remote_ephemeral_key: self.last_remote_ephemeral_key,
            previous_sessions: Vec::new(),
        }
    }

    /// Archive `prior` (plus its own archived history) into `self.previous_sessions`, capped at 40.
    pub fn archive_prior_session(&mut self, mut prior: RatchetSession) {
        let prior_history = std::mem::take(&mut prior.previous_sessions);
        let mut combined = Vec::with_capacity(1 + prior_history.len() + self.previous_sessions.len());
        combined.push(prior);
        combined.extend(prior_history);
        combined.extend(std::mem::take(&mut self.previous_sessions));
        combined.truncate(MAX_PREVIOUS_SESSIONS);
        self.previous_sessions = combined;
    }

    fn dh_ratchet_step(&mut self, remote_ratchet_pub: &[u8; 32]) -> Result<()> {
        let sender_priv = self
            .sender_chain
            .ratchet_priv
            .ok_or_else(|| anyhow!("missing sender ratchet private key"))?;
        let cur_sender_kp = DhKeyPair {
            public: self.sender_chain.ratchet_pub,
            private: sender_priv,
        };
        let dh_recv = cur_sender_kp.diffie_hellman(remote_ratchet_pub);
        let (rk1, recv_ck) = kdf_root(&self.root_key, &dh_recv)?;

        let new_sender_kp = DhKeyPair::generate();
        let dh_send = new_sender_kp.diffie_hellman(remote_ratchet_pub);
        let (rk2, send_ck) = kdf_root(&rk1, &dh_send)?;

        // Match libsignal's `previousCounter = oldSendingChain.chainKey.counter`
        // (last sent message index, or 0 if no messages were sent on the prior chain).
        self.previous_counter = self.sender_chain.index.saturating_sub(1);
        self.root_key = rk2;
        self.last_remote_ephemeral_key = Some(*remote_ratchet_pub);
        self.receiver_chains.push(RatchetChain {
            ratchet_pub: *remote_ratchet_pub,
            ratchet_priv: None,
            chain_key: recv_ck,
            index: 0,
            skipped_keys: HashMap::new(),
            closed: false,
        });
        while self.receiver_chains.len() > MAX_RECEIVER_CHAINS {
            self.receiver_chains.remove(0);
        }
        self.sender_chain = RatchetChain {
            ratchet_pub: new_sender_kp.public,
            ratchet_priv: Some(new_sender_kp.private),
            chain_key: send_ck,
            index: 0,
            skipped_keys: HashMap::new(),
            closed: false,
        };
        Ok(())
    }

    fn to_session_structure(&self) -> proto::SessionStructure {
        let to_chain = |c: &RatchetChain| proto::Chain {
            sender_ratchet_key: Some(encode_djb_public_key(&c.ratchet_pub).to_vec()),
            sender_ratchet_key_private: c.ratchet_priv.map(|p| p.to_vec()),
            chain_key: Some(proto::ChainKey {
                index: Some(c.index),
                key: if c.closed {
                    None
                } else {
                    Some(c.chain_key.to_vec())
                },
            }),
            message_keys: c
                .skipped_keys
                .iter()
                .map(|(idx, mk)| proto::MessageKey {
                    index: Some(*idx),
                    cipher_key: Some(mk.cipher_key.to_vec()),
                    mac_key: Some(mk.mac_key.to_vec()),
                    iv: Some(mk.iv.to_vec()),
                })
                .collect(),
        };
        proto::SessionStructure {
            session_version: Some(3),
            local_identity_public: Some(encode_djb_public_key(&self.local_identity_pub).to_vec()),
            remote_identity_public: Some(encode_djb_public_key(&self.remote_identity_pub).to_vec()),
            root_key: Some(self.root_key.to_vec()),
            previous_counter: Some(self.previous_counter),
            sender_chain: Some(to_chain(&self.sender_chain)),
            receiver_chains: self.receiver_chains.iter().map(to_chain).collect(),
            pending_pre_key: self.pending_pre_key.map(|(pk, spk, base)| {
                proto::PendingPreKey {
                    pre_key_id: pk,
                    signed_pre_key_id: Some(spk as i32),
                    base_key: Some(encode_djb_public_key(&base).to_vec()),
                }
            }),
            remote_registration_id: Some(self.remote_registration_id),
            local_registration_id: Some(self.local_registration_id),
            needs_refresh: Some(false),
            alice_base_key: self
                .alice_base_key
                .map(|k| encode_djb_public_key(&k).to_vec()),
        }
    }

    fn from_session_structure(s: proto::SessionStructure) -> Result<Self> {
        let to_arr32 = |v: Option<Vec<u8>>, name: &str| -> Result<[u8; 32]> {
            let v = v.ok_or_else(|| anyhow!("missing {name}"))?;
            if v.len() != 32 {
                bail!("invalid {name} len {}", v.len());
            }
            let mut a = [0u8; 32];
            a.copy_from_slice(&v);
            Ok(a)
        };
        let to_pub32 = |v: Option<Vec<u8>>, name: &str| -> Result<[u8; 32]> {
            let v = v.ok_or_else(|| anyhow!("missing {name}"))?;
            decode_djb_public_key(&v).with_context(|| format!("invalid {name}"))
        };
        let from_chain = |c: proto::Chain| -> Result<RatchetChain> {
            let ck = c.chain_key.ok_or_else(|| anyhow!("missing chain_key"))?;
            let mut skipped = HashMap::new();
            for mk in c.message_keys {
                let ck_b = mk.cipher_key.unwrap_or_default();
                let mk_b = mk.mac_key.unwrap_or_default();
                let iv_b = mk.iv.unwrap_or_default();
                if ck_b.len() != 32 || mk_b.len() != 32 || iv_b.len() != 16 {
                    bail!("invalid skipped message key lengths in SessionStructure");
                }
                let mut cipher_key = [0u8; 32];
                let mut mac_key = [0u8; 32];
                let mut iv = [0u8; 16];
                cipher_key.copy_from_slice(&ck_b);
                mac_key.copy_from_slice(&mk_b);
                iv.copy_from_slice(&iv_b);
                skipped.insert(
                    mk.index.unwrap_or(0),
                    DerivedMessageKeys {
                        cipher_key,
                        mac_key,
                        iv,
                        msg_seed: None,
                    },
                );
            }
            let (chain_key, closed) = match ck.key {
                Some(key_bytes) => (to_arr32(Some(key_bytes), "chain_key")?, false),
                None => ([0u8; 32], true),
            };
            Ok(RatchetChain {
                ratchet_pub: to_pub32(c.sender_ratchet_key, "ratchet_pub")?,
                ratchet_priv: c
                    .sender_ratchet_key_private
                    .map(|v| to_arr32(Some(v), "ratchet_priv"))
                    .transpose()?,
                chain_key,
                index: ck.index.unwrap_or(0),
                skipped_keys: skipped,
                closed,
            })
        };
        let sender_chain = from_chain(
            s.sender_chain
                .ok_or_else(|| anyhow!("missing sender_chain"))?,
        )?;
        let mut receiver_chains = Vec::new();
        for rc in s.receiver_chains {
            receiver_chains.push(from_chain(rc)?);
        }
        let pending_pre_key = if let Some(ppk) = s.pending_pre_key {
            Some((
                ppk.pre_key_id,
                ppk.signed_pre_key_id.unwrap_or(0) as u32,
                to_pub32(ppk.base_key, "base_key")?,
            ))
        } else {
            None
        };
        let alice_base_key = s
            .alice_base_key
            .map(|v| to_pub32(Some(v), "alice_base_key"))
            .transpose()?;
        let last_remote_ephemeral_key = receiver_chains
            .last()
            .map(|c| c.ratchet_pub)
            .or(alice_base_key);
        Ok(Self {
            local_registration_id: s.local_registration_id.unwrap_or(0),
            remote_registration_id: s.remote_registration_id.unwrap_or(0),
            local_identity_pub: to_pub32(s.local_identity_public, "local_identity_public")?,
            remote_identity_pub: to_pub32(s.remote_identity_public, "remote_identity_public")?,
            root_key: to_arr32(s.root_key, "root_key")?,
            previous_counter: s.previous_counter.unwrap_or(0),
            sender_chain,
            receiver_chains,
            pending_pre_key,
            alice_base_key,
            is_initiator: pending_pre_key.is_some(),
            last_remote_ephemeral_key,
            previous_sessions: Vec::new(),
        })
    }

    /// Serialize session (plus archived `previous_sessions`) into `RecordStructure` protobuf blob.
    pub fn to_proto_bytes(&self) -> Vec<u8> {
        let rec = proto::RecordStructure {
            current_session: Some(self.to_session_structure()),
            previous_sessions: self
                .previous_sessions
                .iter()
                .take(MAX_PREVIOUS_SESSIONS)
                .map(|s| s.to_session_structure())
                .collect(),
        };
        rec.encode_to_vec()
    }

    /// Deserialize `RecordStructure` protobuf blob (supports both 33-byte `0x05` and legacy 32-byte keys).
    pub fn from_proto_bytes(bytes: &[u8]) -> Result<Self> {
        let rec = proto::RecordStructure::decode(bytes).context("decode RecordStructure")?;
        let current = rec
            .current_session
            .ok_or_else(|| anyhow!("RecordStructure missing current_session"))?;
        let mut sess = Self::from_session_structure(current)?;
        for prev in rec.previous_sessions.into_iter().take(MAX_PREVIOUS_SESSIONS) {
            if let Ok(prev_sess) = Self::from_session_structure(prev) {
                sess.previous_sessions.push(prev_sess);
            }
        }
        Ok(sess)
    }

    /// Export this session and archived `previous_sessions` into `libsignal-protocol.static.js`'s
    /// `SessionRecord.serialize()` JSON (`version: "v1"`).
    pub fn to_libsignal_record_json(&self) -> Result<String> {
        let mut sessions_map = serde_json::Map::new();
        let insert_one = |map: &mut serde_json::Map<String, serde_json::Value>,
                          sess: &RatchetSession,
                          closed_ts: i64|
         -> Result<()> {
            let base_key_32 = sess.alice_base_key.unwrap_or(sess.sender_chain.ratchet_pub);
            let base_key_33 = encode_djb_public_key(&base_key_32);
            let base_key_str = bytes_to_latin1(&base_key_33);

            let last_remote_32 = sess
                .last_remote_ephemeral_key
                .or_else(|| sess.receiver_chains.last().map(|c| c.ratchet_pub))
                .unwrap_or(base_key_32);

            let sender_priv = sess
                .sender_chain
                .ratchet_priv
                .ok_or_else(|| anyhow!("missing sender ratchet private key"))?;
            let sender_pub_33 = encode_djb_public_key(&sess.sender_chain.ratchet_pub);

            let mut entry = serde_json::Map::new();
            entry.insert(
                "registrationId".into(),
                serde_json::Value::from(sess.remote_registration_id),
            );
            entry.insert(
                "currentRatchet".into(),
                serde_json::json!({
                    "rootKey": bytes_to_latin1(&sess.root_key),
                    "lastRemoteEphemeralKey": bytes_to_latin1(&encode_djb_public_key(&last_remote_32)),
                    "previousCounter": sess.previous_counter,
                    "ephemeralKeyPair": {
                        "pubKey": bytes_to_latin1(&sender_pub_33),
                        "privKey": bytes_to_latin1(&sender_priv),
                    }
                }),
            );
            entry.insert(
                "indexInfo".into(),
                serde_json::json!({
                    "remoteIdentityKey": bytes_to_latin1(&encode_djb_public_key(&sess.remote_identity_pub)),
                    "closed": closed_ts,
                    "baseKey": base_key_str,
                    "baseKeyType": if sess.is_initiator { 1 } else { 2 },
                }),
            );

            entry.insert(
                bytes_to_latin1(&sender_pub_33),
                serde_json::json!({
                    "messageKeys": {},
                    "chainKey": {
                        "counter": (sess.sender_chain.index as i64) - 1,
                        "key": bytes_to_latin1(&sess.sender_chain.chain_key),
                    },
                    "chainType": 1,
                }),
            );

            let mut old_ratchets = Vec::new();
            let recv_len = sess.receiver_chains.len();
            for (idx, rc) in sess.receiver_chains.iter().enumerate() {
                let rc_pub_33 = encode_djb_public_key(&rc.ratchet_pub);
                let mut mk_map = serde_json::Map::new();
                for (ctr, mk) in &rc.skipped_keys {
                    if let Some(seed) = &mk.msg_seed {
                        mk_map.insert(ctr.to_string(), serde_json::Value::from(bytes_to_latin1(seed)));
                    }
                }
                let mut ck_obj = serde_json::Map::new();
                ck_obj.insert(
                    "counter".into(),
                    serde_json::Value::from((rc.index as i64) - 1),
                );
                if !rc.closed {
                    ck_obj.insert(
                        "key".into(),
                        serde_json::Value::from(bytes_to_latin1(&rc.chain_key)),
                    );
                }
                entry.insert(
                    bytes_to_latin1(&rc_pub_33),
                    serde_json::json!({
                        "messageKeys": mk_map,
                        "chainKey": ck_obj,
                        "chainType": 2,
                    }),
                );
                if idx + 1 < recv_len {
                    old_ratchets.push(serde_json::json!({
                        "added": (idx as u64) + 1,
                        "ephemeralKey": bytes_to_latin1(&rc_pub_33),
                    }));
                }
            }
            entry.insert(
                "oldRatchetList".into(),
                serde_json::Value::Array(old_ratchets),
            );

            if let Some((pre_key_id, signed_key_id, ppk_base)) = sess.pending_pre_key {
                let mut ppk = serde_json::Map::new();
                ppk.insert("signedKeyId".into(), serde_json::Value::from(signed_key_id));
                ppk.insert(
                    "baseKey".into(),
                    serde_json::Value::from(bytes_to_latin1(&encode_djb_public_key(&ppk_base))),
                );
                if let Some(pk_id) = pre_key_id {
                    ppk.insert("preKeyId".into(), serde_json::Value::from(pk_id));
                }
                entry.insert("pendingPreKey".into(), serde_json::Value::Object(ppk));
            }

            map.insert(base_key_str, serde_json::Value::Object(entry));
            Ok(())
        };

        insert_one(&mut sessions_map, self, -1)?;
        for (i, prev) in self
            .previous_sessions
            .iter()
            .take(MAX_PREVIOUS_SESSIONS)
            .enumerate()
        {
            // Assign monotonically decreasing closed timestamps (newest archived has highest ts)
            let closed_ts = (MAX_PREVIOUS_SESSIONS as i64) - (i as i64);
            insert_one(&mut sessions_map, prev, closed_ts)?;
        }

        let root = serde_json::json!({
            "sessions": sessions_map,
            "version": "v1",
        });
        serde_json::to_string(&root).context("serialize libsignal SessionRecord JSON")
    }

    /// Import a `libsignal-protocol.static.js` `SessionRecord.serialize()` JSON string.
    pub fn from_libsignal_record_json(
        json: &str,
        local_identity_pub: [u8; 32],
        local_registration_id: u32,
    ) -> Result<Self> {
        let root: serde_json::Value =
            serde_json::from_str(json).context("parse libsignal SessionRecord JSON")?;
        let sessions_obj = root
            .get("sessions")
            .and_then(|v| v.as_object())
            .ok_or_else(|| anyhow!("SessionRecord JSON missing sessions map"))?;

        let parse_one = |val: &serde_json::Value| -> Result<(i64, RatchetSession)> {
            let obj = val
                .as_object()
                .ok_or_else(|| anyhow!("session entry is not an object"))?;
            let reg_id = obj
                .get("registrationId")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32;
            let index_info = obj
                .get("indexInfo")
                .and_then(|v| v.as_object())
                .ok_or_else(|| anyhow!("missing indexInfo"))?;
            let closed = index_info
                .get("closed")
                .and_then(|v| v.as_i64())
                .unwrap_or(-1);
            let remote_ik_str = index_info
                .get("remoteIdentityKey")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing remoteIdentityKey"))?;
            let remote_identity_pub = decode_djb_public_key(&latin1_to_bytes(remote_ik_str)?)?;
            let alice_base_key = index_info
                .get("baseKey")
                .and_then(|v| v.as_str())
                .map(|s| -> Result<[u8; 32]> { decode_djb_public_key(&latin1_to_bytes(s)?) })
                .transpose()?;
            let is_initiator = index_info
                .get("baseKeyType")
                .and_then(|v| v.as_u64())
                .unwrap_or(1)
                == 1;

            let cur_ratchet = obj
                .get("currentRatchet")
                .and_then(|v| v.as_object())
                .ok_or_else(|| anyhow!("missing currentRatchet"))?;
            let root_key = bytes_to_arr32(
                &latin1_to_bytes(
                    cur_ratchet
                        .get("rootKey")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow!("missing rootKey"))?,
                )?,
                "rootKey",
            )?;
            let previous_counter = cur_ratchet
                .get("previousCounter")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32;
            let last_remote_ephemeral_key = cur_ratchet
                .get("lastRemoteEphemeralKey")
                .and_then(|v| v.as_str())
                .map(|s| -> Result<[u8; 32]> { decode_djb_public_key(&latin1_to_bytes(s)?) })
                .transpose()?;
            let eph_kp = cur_ratchet
                .get("ephemeralKeyPair")
                .and_then(|v| v.as_object())
                .ok_or_else(|| anyhow!("missing ephemeralKeyPair"))?;
            let sender_pub = decode_djb_public_key(&latin1_to_bytes(
                eph_kp
                    .get("pubKey")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("missing ephemeralKeyPair.pubKey"))?,
            )?)?;
            let sender_priv = bytes_to_arr32(
                &latin1_to_bytes(
                    eph_kp
                        .get("privKey")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow!("missing ephemeralKeyPair.privKey"))?,
                )?,
                "ephemeralKeyPair.privKey",
            )?;

            let mut sender_chain: Option<RatchetChain> = None;
            let mut receiver_chains: Vec<RatchetChain> = Vec::new();

            for (k, v) in obj {
                if matches!(
                    k.as_str(),
                    "registrationId"
                        | "currentRatchet"
                        | "indexInfo"
                        | "oldRatchetList"
                        | "pendingPreKey"
                ) {
                    continue;
                }
                let Some(chain_obj) = v.as_object() else {
                    continue;
                };
                let Some(chain_type) = chain_obj.get("chainType").and_then(|x| x.as_u64()) else {
                    continue;
                };
                let chain_pub = decode_djb_public_key(&latin1_to_bytes(k)?)?;
                let ck_obj = chain_obj
                    .get("chainKey")
                    .and_then(|x| x.as_object())
                    .ok_or_else(|| anyhow!("chain missing chainKey"))?;
                let raw_counter = ck_obj
                    .get("counter")
                    .and_then(|x| x.as_i64())
                    .unwrap_or(-1);
                let index = (raw_counter + 1).max(0) as u32;
                let (chain_key, chain_closed) = match ck_obj.get("key").and_then(|x| x.as_str()) {
                    Some(s) => (bytes_to_arr32(&latin1_to_bytes(s)?, "chainKey.key")?, false),
                    None => ([0u8; 32], true),
                };
                let mut skipped_keys = HashMap::new();
                if let Some(mk_obj) = chain_obj.get("messageKeys").and_then(|x| x.as_object()) {
                    for (ctr_str, seed_val) in mk_obj {
                        let ctr = ctr_str.parse::<u32>().context("parse messageKey counter")?;
                        let seed_str = seed_val
                            .as_str()
                            .ok_or_else(|| anyhow!("messageKey seed not string"))?;
                        let seed = bytes_to_arr32(&latin1_to_bytes(seed_str)?, "messageKey seed")?;
                        skipped_keys.insert(ctr, derive_message_keys_from_seed(&seed)?);
                    }
                }
                if chain_type == 1 {
                    sender_chain = Some(RatchetChain {
                        ratchet_pub: chain_pub,
                        ratchet_priv: Some(sender_priv),
                        chain_key,
                        index,
                        skipped_keys,
                        closed: chain_closed,
                    });
                } else if chain_type == 2 {
                    receiver_chains.push(RatchetChain {
                        ratchet_pub: chain_pub,
                        ratchet_priv: None,
                        chain_key,
                        index,
                        skipped_keys,
                        closed: chain_closed,
                    });
                }
            }

            if let Some(last_rem) = last_remote_ephemeral_key {
                if let Some(pos) = receiver_chains.iter().position(|c| c.ratchet_pub == last_rem) {
                    let active = receiver_chains.remove(pos);
                    receiver_chains.push(active);
                }
            }

            let sender_chain = sender_chain.unwrap_or_else(|| RatchetChain {
                ratchet_pub: sender_pub,
                ratchet_priv: Some(sender_priv),
                chain_key: [0u8; 32],
                index: 0,
                skipped_keys: HashMap::new(),
                closed: false,
            });

            let pending_pre_key = if let Some(ppk) = obj.get("pendingPreKey").and_then(|v| v.as_object()) {
                let pre_key_id = ppk.get("preKeyId").and_then(|v| v.as_u64()).map(|n| n as u32);
                let signed_key_id = ppk
                    .get("signedKeyId")
                    .and_then(|v| v.as_u64())
                    .ok_or_else(|| anyhow!("pendingPreKey missing signedKeyId"))?
                    as u32;
                let base_key = decode_djb_public_key(&latin1_to_bytes(
                    ppk.get("baseKey")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow!("pendingPreKey missing baseKey"))?,
                )?)?;
                Some((pre_key_id, signed_key_id, base_key))
            } else {
                None
            };

            Ok((
                closed,
                RatchetSession {
                    local_registration_id,
                    remote_registration_id: reg_id,
                    local_identity_pub,
                    remote_identity_pub,
                    root_key,
                    previous_counter,
                    sender_chain,
                    receiver_chains,
                    pending_pre_key,
                    alice_base_key,
                    is_initiator,
                    last_remote_ephemeral_key,
                    previous_sessions: Vec::new(),
                },
            ))
        };

        let mut open_session: Option<RatchetSession> = None;
        let mut archived: Vec<(i64, RatchetSession)> = Vec::new();
        for val in sessions_obj.values() {
            let (closed, sess) = parse_one(val)?;
            if closed == -1 {
                open_session = Some(sess);
            } else {
                archived.push((closed, sess));
            }
        }
        archived.sort_by(|a, b| b.0.cmp(&a.0));
        let mut current = match open_session {
            Some(s) => s,
            None => archived
                .first()
                .map(|(_, s)| s.clone())
                .ok_or_else(|| anyhow!("SessionRecord JSON contains no sessions"))?,
        };
        current.previous_sessions = archived
            .into_iter()
            .take(MAX_PREVIOUS_SESSIONS)
            .map(|(_, s)| s)
            .collect();
        Ok(current)
    }
}

fn bytes_to_latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn latin1_to_bytes(s: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len());
    for ch in s.chars() {
        let cp = ch as u32;
        if cp > 0xFF {
            bail!("non-latin1 codepoint U+{cp:04X} in libsignal binary string");
        }
        out.push(cp as u8);
    }
    Ok(out)
}

fn bytes_to_arr32(bytes: &[u8], name: &str) -> Result<[u8; 32]> {
    if bytes.len() != 32 {
        bail!("invalid {name} length {} (expected 32)", bytes.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Cached out-of-order message key seed for a Group SenderKey state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedSenderKey {
    pub iteration: u32,
    pub seed: [u8; 32],
}

/// Group E2EE Sender Key state (matching `SenderKeyMessage` & `SenderKeyDistributionMessage` in Zalo PC).
#[derive(Clone, Serialize, Deserialize)]
pub struct GroupSenderKey {
    pub key_id: u32,
    pub iteration: u32,
    pub chain_key: [u8; 32],
    pub sign_public: [u8; 32],
    pub sign_private: Option<[u8; 32]>,
    #[serde(default)]
    pub skipped_keys: Vec<SkippedSenderKey>,
}

impl GroupSenderKey {
    /// Generate a fresh Group SenderKey with 16-bit `key_id` (matching Zalo `Uint16Array`) and Curve25519 signing keypair.
    pub fn generate() -> Self {
        let mut rng = SysRng;
        let key_id = (rng.try_next_u32().expect("OS CSPRNG failure") as u16) as u32;
        let mut chain_key = [0u8; 32];
        rng.try_fill_bytes(&mut chain_key)
            .expect("OS CSPRNG failure");
        let signing = DhKeyPair::generate();
        Self {
            key_id,
            iteration: 0,
            chain_key,
            sign_public: signing.public,
            sign_private: Some(signing.private),
            skipped_keys: Vec::new(),
        }
    }

    pub fn signing_key_33(&self) -> [u8; 33] {
        encode_djb_public_key(&self.sign_public)
    }

    /// Encode `SenderKeyDistributionMessage` with 33-byte `0x05`-prefixed Curve25519 `signing_key`.
    pub fn distribution_bytes(&self) -> Vec<u8> {
        let msg = proto::SenderKeyDistributionMessage {
            id: Some(self.key_id),
            iteration: Some(self.iteration),
            chain_key: Some(self.chain_key.to_vec()),
            signing_key: Some(encode_djb_public_key(&self.sign_public).to_vec()),
        };
        let mut out = vec![SIGNAL_VERSION_BYTE];
        msg.encode(&mut out).expect("encode distribution");
        out
    }

    /// Decode `SenderKeyDistributionMessage` (accepts 33-byte `0x05`-prefixed or 32-byte raw `signing_key`, never panics).
    pub fn from_distribution(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || !is_supported_version(bytes[0]) {
            bail!("invalid SenderKeyDistributionMessage");
        }
        let d = proto::SenderKeyDistributionMessage::decode(&bytes[1..])
            .context("decode SenderKeyDistributionMessage")?;
        let ck_slice = d
            .chain_key
            .as_deref()
            .ok_or_else(|| anyhow!("missing chain_key"))?;
        let ck = bytes_to_arr32(ck_slice, "chain_key")?;
        let sp_slice = d
            .signing_key
            .as_deref()
            .ok_or_else(|| anyhow!("missing signing_key"))?;
        let sp = decode_djb_public_key(sp_slice).context("invalid signing_key")?;
        Ok(Self {
            key_id: d.id.unwrap_or(0),
            iteration: d.iteration.unwrap_or(0),
            chain_key: ck,
            sign_public: sp,
            sign_private: None,
            skipped_keys: Vec::new(),
        })
    }

    /// Encrypt plaintext into wire `SenderKeyMessage`: `[0x33 || proto || curve25519_sig(64B)]`.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let priv_bytes = self
            .sign_private
            .ok_or_else(|| anyhow!("cannot encrypt with receiver-only sender key"))?;
        let (next_ck, _seed, cipher_key, iv) = derive_sender_key_step(&self.chain_key)?;
        let iter = self.iteration;
        self.chain_key = next_ck;
        self.iteration += 1;

        let ct = Aes256CbcEnc::new((&cipher_key).into(), (&iv).into())
            .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
        let msg = proto::SenderKeyMessage {
            id: Some(self.key_id),
            iteration: Some(iter),
            ciphertext: Some(ct),
        };
        let mut out = vec![SIGNAL_VERSION_BYTE];
        msg.encode(&mut out)?;
        let sig = curve25519_sign(&priv_bytes, &out);
        out.extend_from_slice(&sig);
        Ok(out)
    }

    /// Encrypt and wrap in Zalo's outer `0x04` group wire tag + Base64.
    pub fn encrypt_wire_b64(&mut self, plaintext: &[u8]) -> Result<String> {
        let bytes = self.encrypt(plaintext)?;
        Ok(EncryptedEnvelope {
            kind: CiphertextKind::SenderKeyMessage,
            bytes,
        }
        .to_zalo_wire_b64())
    }

    /// Atomically verify Curve25519 signature and decrypt a `SenderKeyMessage` (supports out-of-order up to `MAX_SKIP`).
    pub fn decrypt(&mut self, wire: &[u8]) -> Result<Vec<u8>> {
        if wire.len() < 1 + SIGNATURE_LEN || !is_supported_version(wire[0]) {
            bail!("invalid SenderKeyMessage");
        }
        let body_end = wire.len() - SIGNATURE_LEN;
        let body = &wire[..body_end];
        let mut sig = [0u8; SIGNATURE_LEN];
        sig.copy_from_slice(&wire[body_end..]);
        let sign_pub_33 = encode_djb_public_key(&self.sign_public);
        if !curve25519_verify(&sign_pub_33, body, &sig) {
            bail!("SenderKeyMessage signature invalid");
        }
        let msg = proto::SenderKeyMessage::decode(&body[1..]).context("decode SenderKeyMessage")?;
        let msg_key_id = msg.id.unwrap_or(0);
        if msg_key_id != self.key_id {
            bail!(
                "SenderKeyMessage key_id mismatch (expected {}, got {msg_key_id})",
                self.key_id
            );
        }
        let target_iter = msg.iteration.unwrap_or(0);
        let ct = msg
            .ciphertext
            .ok_or_else(|| anyhow!("missing ciphertext"))?;

        let mut candidate = self.clone();
        let (cipher_key, iv) = if target_iter < candidate.iteration {
            let pos = candidate
                .skipped_keys
                .iter()
                .position(|sk| sk.iteration == target_iter)
                .ok_or_else(|| anyhow!("stale or duplicate sender key iteration {target_iter}"))?;
            let removed = candidate.skipped_keys.remove(pos);
            derive_sender_message_keys_from_seed(&removed.seed)?
        } else {
            let gap = target_iter - candidate.iteration;
            if gap > MAX_SKIP {
                bail!("sender key iteration gap {gap} exceeds MAX_SKIP ({MAX_SKIP})");
            }
            while candidate.iteration < target_iter {
                let (next_ck, seed, _, _) = derive_sender_key_step(&candidate.chain_key)?;
                candidate.skipped_keys.push(SkippedSenderKey {
                    iteration: candidate.iteration,
                    seed,
                });
                while candidate.skipped_keys.len() > MAX_SENDER_KEY_MESSAGE_KEYS {
                    candidate.skipped_keys.remove(0);
                }
                candidate.chain_key = next_ck;
                candidate.iteration += 1;
            }
            let (next_ck, _seed, cipher_key, iv) = derive_sender_key_step(&candidate.chain_key)?;
            candidate.chain_key = next_ck;
            candidate.iteration += 1;
            (cipher_key, iv)
        };

        let plaintext = Aes256CbcDec::new((&cipher_key).into(), (&iv).into())
            .decrypt_padded_vec_mut::<Pkcs7>(&ct)
            .map_err(|e| anyhow!("SenderKey decrypt failed: {e:?}"))?;

        *self = candidate;
        Ok(plaintext)
    }

    /// Unwrap Zalo's outer `0x04` group wire Base64 and decrypt.
    pub fn decrypt_wire_b64(&mut self, wire_b64: &str) -> Result<Vec<u8>> {
        let env = EncryptedEnvelope::from_zalo_wire_b64(wire_b64)?;
        if env.kind != CiphertextKind::SenderKeyMessage {
            bail!("expected SenderKeyMessage (0x04), got {:?}", env.kind);
        }
        self.decrypt(&env.bytes)
    }

    fn to_state_structure(&self) -> proto::SenderKeyStateStructure {
        proto::SenderKeyStateStructure {
            sender_key_id: Some(self.key_id),
            sender_chain_key: Some(proto::SenderChainKey {
                iteration: Some(self.iteration),
                seed: Some(self.chain_key.to_vec()),
            }),
            sender_signing_key: Some(proto::SenderSigningKey {
                public: Some(encode_djb_public_key(&self.sign_public).to_vec()),
                private: self.sign_private.map(|p| p.to_vec()),
            }),
            sender_message_keys: self
                .skipped_keys
                .iter()
                .map(|sk| proto::SenderMessageKey {
                    iteration: Some(sk.iteration),
                    seed: Some(sk.seed.to_vec()),
                })
                .collect(),
        }
    }

    fn from_state_structure(s: proto::SenderKeyStateStructure) -> Result<Self> {
        let ck = s
            .sender_chain_key
            .ok_or_else(|| anyhow!("missing sender_chain_key"))?;
        let chain_key = bytes_to_arr32(
            ck.seed.as_deref().ok_or_else(|| anyhow!("missing seed"))?,
            "sender_chain_key.seed",
        )?;
        let sk = s
            .sender_signing_key
            .ok_or_else(|| anyhow!("missing sender_signing_key"))?;
        let sign_public = decode_djb_public_key(
            sk.public
                .as_deref()
                .ok_or_else(|| anyhow!("missing sender_signing_key.public"))?,
        )?;
        let sign_private = sk
            .private
            .as_deref()
            .map(|p| bytes_to_arr32(p, "sender_signing_key.private"))
            .transpose()?;
        let mut skipped_keys = Vec::with_capacity(s.sender_message_keys.len());
        for mk in s.sender_message_keys {
            let seed = bytes_to_arr32(
                mk.seed
                    .as_deref()
                    .ok_or_else(|| anyhow!("missing sender_message_key.seed"))?,
                "sender_message_key.seed",
            )?;
            skipped_keys.push(SkippedSenderKey {
                iteration: mk.iteration.unwrap_or(0),
                seed,
            });
        }
        Ok(Self {
            key_id: s.sender_key_id.unwrap_or(0),
            iteration: ck.iteration.unwrap_or(0),
            chain_key,
            sign_public,
            sign_private,
            skipped_keys,
        })
    }
}

/// Multi-state Group SenderKey record (holds up to `MAX_STATES = 5` states keyed by `key_id`,
/// matching Zalo PC `SenderKeyRecord`).
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct GroupSenderKeyRecord {
    pub states: Vec<GroupSenderKey>,
}

impl GroupSenderKeyRecord {
    pub fn new() -> Self {
        Self { states: Vec::new() }
    }

    pub fn is_empty(&self) -> bool {
        self.states.is_empty()
    }

    /// Replace all states with a single state (used when initializing local own sender key).
    pub fn set_state(&mut self, state: GroupSenderKey) {
        self.states = vec![state];
    }

    /// Prepend a new sender key state, matching Zalo's `SenderKeyRecord.addSenderKeyState` (`MAX_STATES = 5`).
    pub fn add_state(&mut self, state: GroupSenderKey) {
        self.states.retain(|existing| {
            !(existing.key_id == state.key_id
                && existing.iteration == state.iteration
                && existing.skipped_keys.is_empty())
        });
        self.states.insert(0, state);
        self.states.truncate(MAX_SENDER_KEY_STATES);
    }

    pub fn add_from_distribution(&mut self, dist_bytes: &[u8]) -> Result<()> {
        let state = GroupSenderKey::from_distribution(dist_bytes)?;
        self.add_state(state);
        Ok(())
    }

    pub fn active_state(&self) -> Option<&GroupSenderKey> {
        self.states.first()
    }

    pub fn active_state_mut(&mut self) -> Option<&mut GroupSenderKey> {
        self.states.first_mut()
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let state = self
            .states
            .first_mut()
            .ok_or_else(|| anyhow!("no sender key state available for encryption"))?;
        state.encrypt(plaintext)
    }

    /// Decrypt a `SenderKeyMessage` by trying all stored states matching `msg.id`.
    pub fn decrypt(&mut self, wire: &[u8]) -> Result<Vec<u8>> {
        if wire.len() < 1 + SIGNATURE_LEN || !is_supported_version(wire[0]) {
            bail!("invalid SenderKeyMessage");
        }
        let body_end = wire.len() - SIGNATURE_LEN;
        let msg =
            proto::SenderKeyMessage::decode(&wire[1..body_end]).context("decode SenderKeyMessage")?;
        let key_id = msg.id.unwrap_or(0);

        let mut last_err: Option<anyhow::Error> = None;
        let mut matched_any = false;
        for state in &mut self.states {
            if state.key_id != key_id {
                continue;
            }
            matched_any = true;
            match state.decrypt(wire) {
                Ok(pt) => return Ok(pt),
                Err(e) => last_err = Some(e),
            }
        }
        if !matched_any {
            bail!("no sender key state found for key_id {key_id}");
        }
        Err(last_err.unwrap_or_else(|| anyhow!("group sender key decryption failed")))
    }

    pub fn to_proto_bytes(&self) -> Vec<u8> {
        let rec = proto::SenderKeyRecordStructure {
            sender_key_states: self.states.iter().map(|s| s.to_state_structure()).collect(),
        };
        rec.encode_to_vec()
    }

    pub fn from_proto_bytes(bytes: &[u8]) -> Result<Self> {
        let rec = proto::SenderKeyRecordStructure::decode(bytes)
            .context("decode SenderKeyRecordStructure")?;
        let mut states = Vec::with_capacity(rec.sender_key_states.len());
        for s in rec.sender_key_states {
            states.push(GroupSenderKey::from_state_structure(s)?);
        }
        states.truncate(MAX_SENDER_KEY_STATES);
        Ok(Self { states })
    }
}

/// Derive Group SenderKey `(cipher_key, iv)` from 32-byte message seed using `"ZaloGroup"`.
/// Matches Zalo PC `SenderMessageKey.init()`: `iv = okm[0..16]`, `cipher_key = okm[16..48]`.
fn derive_sender_message_keys_from_seed(seed: &[u8; 32]) -> Result<([u8; 32], [u8; 16])> {
    let mut okm = [0u8; 48];
    hkdf_derive(&[0u8; 32], seed, INFO_ZALO_GROUP, &mut okm)?;
    let mut iv = [0u8; 16];
    let mut cipher_key = [0u8; 32];
    iv.copy_from_slice(&okm[..16]);
    cipher_key.copy_from_slice(&okm[16..48]);
    Ok((cipher_key, iv))
}

fn derive_sender_key_step(
    chain_key: &[u8; 32],
) -> Result<([u8; 32], [u8; 32], [u8; 32], [u8; 16])> {
    let mut m1 = <HmacSha256 as Mac>::new_from_slice(chain_key)?;
    m1.update(&[0x01]);
    let seed_bytes = m1.finalize().into_bytes();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_bytes);

    let mut m2 = <HmacSha256 as Mac>::new_from_slice(chain_key)?;
    m2.update(&[0x02]);
    let next_bytes = m2.finalize().into_bytes();
    let mut next_ck = [0u8; 32];
    next_ck.copy_from_slice(&next_bytes);

    let (cipher_key, iv) = derive_sender_message_keys_from_seed(&seed)?;
    Ok((next_ck, seed, cipher_key, iv))
}

/// Compute raw 60-digit Signal Safety Number matching `libsignal.FingerprintGenerator(5200).createFor()`.
/// Accepts 32-byte raw or 33-byte `0x05`-prefixed Curve25519 identity keys.
pub fn compute_safety_number_raw(
    local_uid: &str,
    local_ik: &[u8],
    remote_uid: &str,
    remote_ik: &[u8],
) -> Result<String> {
    let local_33 = normalize_djb_public_key(local_ik).context("normalize local_ik")?;
    let remote_33 = normalize_djb_public_key(remote_ik).context("normalize remote_ik")?;
    let fp_local = fingerprint_30_digits(local_uid, &local_33);
    let fp_remote = fingerprint_30_digits(remote_uid, &remote_33);
    let mut pair = [fp_local, fp_remote];
    pair.sort();
    Ok(format!("{}{}", pair[0], pair[1]))
}

/// Signal Safety Number formatted into 12 space-separated 5-digit groups (60 digits total).
/// Matches `libsignal.FingerprintGenerator(5200)` with 33-byte `0x05`-prefixed keys.
pub fn compute_safety_number(
    local_uid: &str,
    local_ik: &[u8; 32],
    remote_uid: &str,
    remote_ik: &[u8; 32],
) -> String {
    let raw = compute_safety_number_raw(local_uid, local_ik, remote_uid, remote_ik)
        .expect("32-byte keys always normalize");
    format_safety_number_groups(&raw)
}

fn format_safety_number_groups(raw_60: &str) -> String {
    raw_60
        .as_bytes()
        .chunks(5)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

fn fingerprint_30_digits(uid: &str, ik_33: &[u8; 33]) -> String {
    let mut hash = {
        let mut h = Sha512::new();
        h.update([0u8, 0u8]);
        h.update(ik_33);
        h.update(uid.as_bytes());
        h.update(ik_33);
        h.finalize()
    };
    for _ in 0..5199 {
        let mut h = Sha512::new();
        h.update(hash);
        h.update(ik_33);
        hash = h.finalize();
    }
    let mut digits = String::with_capacity(30);
    for chunk in hash[..30].chunks_exact(5) {
        let val = ((chunk[0] as u64) << 32)
            | ((chunk[1] as u64) << 24)
            | ((chunk[2] as u64) << 16)
            | ((chunk[3] as u64) << 8)
            | (chunk[4] as u64);
        digits.push_str(&format!("{:05}", val % 100_000));
    }
    digits
}

/// Serializable snapshot of local E2EE identity, signed prekey, and one-time prekeys.
#[derive(Clone, Serialize, Deserialize)]
pub struct PersistedE2eeState {
    pub local_uid: String,
    pub identity: LocalIdentity,
    pub signed_pre_key_id: u32,
    pub signed_pre_key: DhKeyPair,
    pub signed_pre_key_sig: Vec<u8>,
    pub pre_keys: HashMap<u32, DhKeyPair>,
}

/// High-level E2EE manager holding local identity, prekeys, 1:1 sessions, and group sender keys.
pub struct E2eeEngine {
    pub local_uid: String,
    pub identity: LocalIdentity,
    pub signed_pre_key_id: u32,
    pub signed_pre_key: DhKeyPair,
    pub signed_pre_key_sig: [u8; 64],
    pub pre_keys: HashMap<u32, DhKeyPair>,
    pub sessions: HashMap<String, RatchetSession>,
    pub group_keys: HashMap<String, GroupSenderKey>,
    pub group_records: HashMap<String, GroupSenderKeyRecord>,
}

impl E2eeEngine {
    pub fn new(local_uid: impl Into<String>) -> Self {
        let identity = LocalIdentity::generate();
        let signed_pre_key = DhKeyPair::generate();
        let signed_pre_key_sig = identity.sign(&signed_pre_key.public_key_33());
        let mut pre_keys = HashMap::new();
        for id in 1..=20 {
            pre_keys.insert(id, DhKeyPair::generate());
        }
        Self {
            local_uid: local_uid.into(),
            identity,
            signed_pre_key_id: 1,
            signed_pre_key,
            signed_pre_key_sig,
            pre_keys,
            sessions: HashMap::new(),
            group_keys: HashMap::new(),
            group_records: HashMap::new(),
        }
    }

    /// Deterministic Zalo PC identity derivation:
    /// `IK = Curve25519(SHA-256("${user_id}:${device_id}"))`, `signed_pre_key_id = reg_id + 1`,
    /// and 20 one-time prekeys with IDs `reg_id + 3 ..= reg_id + 22`.
    pub fn from_zalo_seed(user_id: &str, device_id: u32) -> Self {
        let reg_id = (SysRng.try_next_u32().expect("OS CSPRNG failure") & 0x3FFF).max(1);
        Self::from_zalo_seed_with_reg_id(user_id, device_id, reg_id)
    }

    /// Deterministic Zalo PC identity derivation with an explicit `registration_id`.
    pub fn from_zalo_seed_with_reg_id(user_id: &str, device_id: u32, registration_id: u32) -> Self {
        let seed_input = format!("{user_id}:{device_id}");
        let seed: [u8; 32] = Sha256::digest(seed_input.as_bytes()).into();
        let identity = LocalIdentity::from_seed(seed, registration_id);
        let signed_pre_key_id = registration_id.saturating_add(1);
        let signed_pre_key = DhKeyPair::generate();
        let signed_pre_key_sig = identity.sign(&signed_pre_key.public_key_33());
        let mut pre_keys = HashMap::new();
        for offset in 3u32..=22 {
            pre_keys.insert(registration_id.saturating_add(offset), DhKeyPair::generate());
        }
        Self {
            local_uid: user_id.to_string(),
            identity,
            signed_pre_key_id,
            signed_pre_key,
            signed_pre_key_sig,
            pre_keys,
            sessions: HashMap::new(),
            group_keys: HashMap::new(),
            group_records: HashMap::new(),
        }
    }

    pub fn export_local_state(&self) -> PersistedE2eeState {
        PersistedE2eeState {
            local_uid: self.local_uid.clone(),
            identity: self.identity.clone(),
            signed_pre_key_id: self.signed_pre_key_id,
            signed_pre_key: self.signed_pre_key.clone(),
            signed_pre_key_sig: self.signed_pre_key_sig.to_vec(),
            pre_keys: self.pre_keys.clone(),
        }
    }

    pub fn export_local_state_json(&self) -> Result<String> {
        serde_json::to_string(&self.export_local_state()).context("serialize PersistedE2eeState")
    }

    pub fn from_local_state(state: PersistedE2eeState) -> Result<Self> {
        if state.signed_pre_key_sig.len() != SIGNATURE_LEN {
            bail!(
                "invalid signed_pre_key_sig len {} (expected {SIGNATURE_LEN})",
                state.signed_pre_key_sig.len()
            );
        }
        let mut signed_pre_key_sig = [0u8; SIGNATURE_LEN];
        signed_pre_key_sig.copy_from_slice(&state.signed_pre_key_sig);
        if !curve25519_verify(
            &state.identity.public_key_33(),
            &state.signed_pre_key.public_key_33(),
            &signed_pre_key_sig,
        ) {
            bail!("persisted signed_pre_key signature does not match identity key");
        }
        Ok(Self {
            local_uid: state.local_uid,
            identity: state.identity,
            signed_pre_key_id: state.signed_pre_key_id,
            signed_pre_key: state.signed_pre_key,
            signed_pre_key_sig,
            pre_keys: state.pre_keys,
            sessions: HashMap::new(),
            group_keys: HashMap::new(),
            group_records: HashMap::new(),
        })
    }

    pub fn from_local_state_json(json: &str) -> Result<Self> {
        let state: PersistedE2eeState =
            serde_json::from_str(json).context("deserialize PersistedE2eeState")?;
        Self::from_local_state(state)
    }

    pub fn public_bundle(&self, pre_key_id: Option<u32>) -> PreKeyBundle {
        let (pk_id, pk) = pre_key_id
            .and_then(|id| self.pre_keys.get(&id).map(|kp| (Some(id), Some(kp.public))))
            .unwrap_or((None, None));
        PreKeyBundle {
            registration_id: self.identity.registration_id,
            identity_key: self.identity.dh_identity.public,
            signed_pre_key_id: self.signed_pre_key_id,
            signed_pre_key: self.signed_pre_key.public,
            signed_pre_key_signature: self.signed_pre_key_sig.to_vec(),
            pre_key_id: pk_id,
            pre_key: pk,
        }
    }

    pub fn establish_session(&mut self, peer_id: &str, bundle: &PreKeyBundle) -> Result<()> {
        let mut sess = RatchetSession::init_alice(&self.identity, bundle)?;
        if let Some(prior) = self.sessions.remove(peer_id) {
            sess.archive_prior_session(prior);
        }
        self.sessions.insert(peer_id.to_string(), sess);
        Ok(())
    }

    pub fn encrypt_for(&mut self, peer_id: &str, plaintext: &[u8]) -> Result<EncryptedEnvelope> {
        let sess = self
            .sessions
            .get_mut(peer_id)
            .ok_or_else(|| anyhow!("no E2EE session for {peer_id}"))?;
        sess.encrypt(plaintext)
    }

    pub fn decrypt_from(&mut self, peer_id: &str, envelope: &EncryptedEnvelope) -> Result<Vec<u8>> {
        match envelope.kind {
            CiphertextKind::PreKeySignalMessage => {
                if envelope.bytes.is_empty() || !is_supported_version(envelope.bytes[0]) {
                    bail!("invalid PreKeySignalMessage version");
                }
                let pk_msg = proto::PreKeySignalMessage::decode(&envelope.bytes[1..])
                    .context("decode PreKeySignalMessage")?;
                let remote_ik_bytes = pk_msg
                    .identity_key
                    .as_deref()
                    .ok_or_else(|| anyhow!("missing identity_key"))?;
                let remote_ik =
                    decode_djb_public_key(remote_ik_bytes).context("invalid identity_key")?;

                let base_key_bytes = pk_msg
                    .base_key
                    .as_deref()
                    .ok_or_else(|| anyhow!("missing base_key"))?;
                let base_key = decode_djb_public_key(base_key_bytes).context("invalid base_key")?;

                let inner = pk_msg
                    .message
                    .ok_or_else(|| anyhow!("missing inner SignalMessage"))?;

                if let Some(sess) = self.sessions.get_mut(peer_id) {
                    if sess.remote_identity_pub == remote_ik
                        && sess.alice_base_key == Some(base_key)
                    {
                        return sess.decrypt_signal_message(&inner);
                    }
                    if let Some(prev) = sess.previous_sessions.iter_mut().find(|p| {
                        p.remote_identity_pub == remote_ik && p.alice_base_key == Some(base_key)
                    }) {
                        return prev.decrypt_signal_message(&inner);
                    }
                }

                if let Some(spk_id) = pk_msg.signed_pre_key_id {
                    if spk_id != self.signed_pre_key_id {
                        bail!(
                            "unknown signed_pre_key_id {spk_id} (local={})",
                            self.signed_pre_key_id
                        );
                    }
                }

                let opk = match pk_msg.pre_key_id {
                    Some(id) => Some(
                        self.pre_keys
                            .get(&id)
                            .ok_or_else(|| anyhow!("unknown or already-consumed pre_key_id {id}"))?,
                    ),
                    None => None,
                };
                let mut sess = RatchetSession::init_bob(
                    &self.identity,
                    &self.signed_pre_key,
                    opk,
                    pk_msg.registration_id.unwrap_or(0),
                    remote_ik,
                    base_key,
                )?;
                let pt = sess.decrypt_signal_message(&inner)?;
                if let Some(id) = pk_msg.pre_key_id {
                    self.pre_keys.remove(&id);
                }
                if let Some(prior) = self.sessions.remove(peer_id) {
                    sess.archive_prior_session(prior);
                }
                self.sessions.insert(peer_id.to_string(), sess);
                Ok(pt)
            }
            CiphertextKind::SignalMessage => {
                let sess = self
                    .sessions
                    .get_mut(peer_id)
                    .ok_or_else(|| anyhow!("no E2EE session for {peer_id}"))?;
                match sess.decrypt_signal_message_inner(&envelope.bytes) {
                    Ok(pt) => Ok(pt),
                    Err((DecryptFailureKind::DuplicateCounter, err)) => Err(err),
                    Err((DecryptFailureKind::Other, primary_err)) => {
                        for prev in &mut sess.previous_sessions {
                            if let Ok(pt) = prev.decrypt_signal_message(&envelope.bytes) {
                                return Ok(pt);
                            }
                        }
                        Err(primary_err)
                    }
                }
            }
            CiphertextKind::SenderKeyMessage => {
                bail!("SenderKeyMessage must be decrypted with decrypt_group_wire_b64 or GroupSenderKey")
            }
        }
    }

    /// Encrypt 1:1 plaintext into Zalo's Base64 outer wire format (`0x01 || SignalMessage` or `0x03 || PreKeySignalMessage`).
    pub fn encrypt_wire_b64(&mut self, peer_id: &str, plaintext: &[u8]) -> Result<String> {
        let env = self.encrypt_for(peer_id, plaintext)?;
        Ok(env.to_zalo_wire_b64())
    }

    /// Decrypt Zalo's Base64 outer wire format (`0x01` or `0x03`) for 1:1 chat.
    pub fn decrypt_wire_b64(&mut self, peer_id: &str, wire_b64: &str) -> Result<Vec<u8>> {
        let env = EncryptedEnvelope::from_zalo_wire_b64(wire_b64)?;
        self.decrypt_from(peer_id, &env)
    }

    /// Encrypt group plaintext using `group_records` (or `group_keys` fallback) into Zalo's `0x04` Base64 wire format.
    pub fn encrypt_group_wire_b64(&mut self, group_key: &str, plaintext: &[u8]) -> Result<String> {
        let bytes = if let Some(rec) = self.group_records.get_mut(group_key) {
            rec.encrypt(plaintext)?
        } else if let Some(sk) = self.group_keys.get_mut(group_key) {
            sk.encrypt(plaintext)?
        } else {
            bail!("no group sender key for {group_key}");
        };
        Ok(EncryptedEnvelope {
            kind: CiphertextKind::SenderKeyMessage,
            bytes,
        }
        .to_zalo_wire_b64())
    }

    /// Decrypt Zalo's `0x04` Base64 group wire payload using `group_records` (or `group_keys` fallback).
    pub fn decrypt_group_wire_b64(&mut self, group_key: &str, wire_b64: &str) -> Result<Vec<u8>> {
        let env = EncryptedEnvelope::from_zalo_wire_b64(wire_b64)?;
        if env.kind != CiphertextKind::SenderKeyMessage {
            bail!("expected SenderKeyMessage (0x04), got {:?}", env.kind);
        }
        if let Some(rec) = self.group_records.get_mut(group_key) {
            rec.decrypt(&env.bytes)
        } else if let Some(sk) = self.group_keys.get_mut(group_key) {
            sk.decrypt(&env.bytes)
        } else {
            bail!("no group sender key for {group_key}");
        }
    }

    pub fn safety_number_for(&self, peer_id: &str) -> Option<String> {
        let sess = self.sessions.get(peer_id)?;
        Some(compute_safety_number(
            &self.local_uid,
            &self.identity.dh_identity.public,
            peer_id,
            &sess.remote_identity_pub,
        ))
    }

    pub fn safety_number_raw_for(&self, peer_id: &str) -> Option<String> {
        let sess = self.sessions.get(peer_id)?;
        compute_safety_number_raw(
            &self.local_uid,
            &self.identity.dh_identity.public,
            peer_id,
            &sess.remote_identity_pub,
        )
        .ok()
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signal_x3dh_double_ratchet_and_out_of_order() {
        let mut alice = E2eeEngine::new("alice");
        let mut bob = E2eeEngine::new("bob");

        let bob_bundle = bob.public_bundle(Some(1));
        alice.establish_session("bob", &bob_bundle).unwrap();

        // Alice sends 3 messages before Bob replies (test out-of-order delivery!)
        let m1 = alice
            .encrypt_for("bob", b"Chao Bob! Tin nhan E2EE so 1")
            .unwrap();
        let m2 = alice.encrypt_for("bob", b"Tin nhan so 2 (den sau)").unwrap();
        let m3 = alice
            .encrypt_for("bob", b"Tin nhan so 3 (den truoc)")
            .unwrap();
        assert_eq!(m1.kind, CiphertextKind::PreKeySignalMessage);

        // Bob decrypts m1 first to establish session
        assert_eq!(
            bob.decrypt_from("alice", &m1).unwrap(),
            b"Chao Bob! Tin nhan E2EE so 1"
        );
        // Now Bob decrypts m3 BEFORE m2 (out-of-order!)
        let m3_inner = EncryptedEnvelope {
            kind: CiphertextKind::SignalMessage,
            bytes: proto::PreKeySignalMessage::decode(&m3.bytes[1..])
                .unwrap()
                .message
                .unwrap(),
        };
        let m2_inner = EncryptedEnvelope {
            kind: CiphertextKind::SignalMessage,
            bytes: proto::PreKeySignalMessage::decode(&m2.bytes[1..])
                .unwrap()
                .message
                .unwrap(),
        };
        assert_eq!(
            bob.decrypt_from("alice", &m3_inner).unwrap(),
            b"Tin nhan so 3 (den truoc)"
        );
        assert_eq!(
            bob.decrypt_from("alice", &m2_inner).unwrap(),
            b"Tin nhan so 2 (den sau)"
        );

        // Bob replies -> triggers DH ratchet step!
        let r1 = bob
            .encrypt_for("alice", b"Xin chao Alice! Ratchet buoc 1")
            .unwrap();
        assert_eq!(r1.kind, CiphertextKind::SignalMessage);
        assert_eq!(
            alice.decrypt_from("bob", &r1).unwrap(),
            b"Xin chao Alice! Ratchet buoc 1"
        );

        // Alice replies again -> second DH ratchet step!
        let a2 = alice
            .encrypt_for("bob", b"Ratchet buoc 2 thanh cong!")
            .unwrap();
        assert_eq!(a2.kind, CiphertextKind::SignalMessage);
        let a2_proto =
            proto::SignalMessage::decode(&a2.bytes[1..a2.bytes.len() - MAC_LEN]).unwrap();
        assert_eq!(a2_proto.previous_counter, Some(2));
        assert_eq!(a2_proto.ratchet_key.as_ref().unwrap().len(), 33);
        assert_eq!(a2_proto.ratchet_key.as_ref().unwrap()[0], DJB_TYPE);
        assert_eq!(
            bob.decrypt_from("alice", &a2).unwrap(),
            b"Ratchet buoc 2 thanh cong!"
        );

        // Safety numbers MUST match identically on both ends!
        let sn_a = alice.safety_number_for("bob").unwrap();
        let sn_b = bob.safety_number_for("alice").unwrap();
        assert_eq!(sn_a, sn_b);
        assert_eq!(sn_a.split_whitespace().count(), 12);
        assert_eq!(
            sn_a.replace(' ', ""),
            alice.safety_number_raw_for("bob").unwrap()
        );

        // Protobuf serialization roundtrip of RatchetSession
        let blob = alice.sessions["bob"].to_proto_bytes();
        let restored = RatchetSession::from_proto_bytes(&blob).unwrap();
        assert_eq!(restored.root_key, alice.sessions["bob"].root_key);
    }

    #[test]
    fn test_group_sender_key_e2ee() {
        let mut sender = GroupSenderKey::generate();
        assert!(sender.key_id <= u16::MAX as u32);
        let dist = sender.distribution_bytes();
        let dist_proto = proto::SenderKeyDistributionMessage::decode(&dist[1..]).unwrap();
        assert_eq!(dist_proto.signing_key.as_ref().unwrap().len(), 33);
        assert_eq!(dist_proto.signing_key.as_ref().unwrap()[0], DJB_TYPE);

        let mut receiver = GroupSenderKey::from_distribution(&dist).unwrap();

        let ct1 = sender.encrypt(b"Nhom Zalo E2EE 1").unwrap();
        let ct2 = sender.encrypt(b"Nhom Zalo E2EE 2").unwrap();
        let ct3 = sender.encrypt(b"Nhom Zalo E2EE 3").unwrap();
        assert_eq!(receiver.decrypt(&ct3).unwrap(), b"Nhom Zalo E2EE 3");
        assert_eq!(receiver.decrypt(&ct1).unwrap(), b"Nhom Zalo E2EE 1");
        assert_eq!(receiver.decrypt(&ct2).unwrap(), b"Nhom Zalo E2EE 2");
        assert!(receiver.decrypt(&ct2).is_err());
    }

    #[test]
    fn test_group_sender_key_record_multi_state_and_do_not_panic_on_bad_dist() {
        let mut s1 = GroupSenderKey::generate();
        let mut s2 = GroupSenderKey::generate();
        while s2.key_id == s1.key_id {
            s2 = GroupSenderKey::generate();
        }
        let mut rec = GroupSenderKeyRecord::new();
        rec.add_from_distribution(&s1.distribution_bytes()).unwrap();
        rec.add_from_distribution(&s2.distribution_bytes()).unwrap();

        let m1 = s1.encrypt(b"from old key_id").unwrap();
        let m2 = s2.encrypt(b"from new key_id").unwrap();
        assert_eq!(rec.decrypt(&m2).unwrap(), b"from new key_id");
        assert_eq!(rec.decrypt(&m1).unwrap(), b"from old key_id");

        let proto_bytes = rec.to_proto_bytes();
        let mut restored = GroupSenderKeyRecord::from_proto_bytes(&proto_bytes).unwrap();
        let m3 = s1.encrypt(b"after restore").unwrap();
        assert_eq!(restored.decrypt(&m3).unwrap(), b"after restore");

        assert!(GroupSenderKey::from_distribution(&[0x33, 0x1a, 0x03, 1, 2, 3]).is_err());
    }

    #[test]
    fn test_consecutive_prekey_messages_with_opk_decrypt_and_out_of_order() {
        let mut alice = E2eeEngine::new("alice");
        let mut bob = E2eeEngine::new("bob");
        alice
            .establish_session("bob", &bob.public_bundle(Some(1)))
            .unwrap();

        let m1 = alice.encrypt_for("bob", b"burst 1").unwrap();
        let m2 = alice.encrypt_for("bob", b"burst 2").unwrap();
        let m3 = alice.encrypt_for("bob", b"burst 3").unwrap();
        assert_eq!(m1.kind, CiphertextKind::PreKeySignalMessage);
        assert_eq!(m2.kind, CiphertextKind::PreKeySignalMessage);
        assert_eq!(m3.kind, CiphertextKind::PreKeySignalMessage);

        assert_eq!(bob.decrypt_from("alice", &m1).unwrap(), b"burst 1");
        assert_eq!(bob.decrypt_from("alice", &m3).unwrap(), b"burst 3");
        assert_eq!(bob.decrypt_from("alice", &m2).unwrap(), b"burst 2");
    }

    #[test]
    fn test_forged_pre_session_signal_preserves_pending_prekey() {
        let mut alice = E2eeEngine::new("alice");
        let mut bob = E2eeEngine::new("bob");
        alice
            .establish_session("bob", &bob.public_bundle(None))
            .unwrap();

        let bogus = proto::SignalMessage {
            ratchet_key: Some(encode_djb_public_key(&[0x42; 32]).to_vec()),
            counter: Some(0),
            previous_counter: Some(0),
            ciphertext: Some(vec![0u8; 16]),
        };
        let mut bogus_wire = vec![SIGNAL_VERSION_BYTE];
        bogus.encode(&mut bogus_wire).unwrap();
        bogus_wire.extend_from_slice(&[0u8; MAC_LEN]);
        let forged_pre = EncryptedEnvelope {
            kind: CiphertextKind::SignalMessage,
            bytes: bogus_wire,
        };
        assert!(alice.decrypt_from("bob", &forged_pre).is_err());

        let m1 = alice.encrypt_for("bob", b"first real msg").unwrap();
        assert_eq!(m1.kind, CiphertextKind::PreKeySignalMessage);
        assert_eq!(bob.decrypt_from("alice", &m1).unwrap(), b"first real msg");
    }

    #[test]
    fn test_forged_ratchet_packet_does_not_poison_established_session() {
        let mut alice = E2eeEngine::new("alice");
        let mut bob = E2eeEngine::new("bob");
        alice
            .establish_session("bob", &bob.public_bundle(None))
            .unwrap();

        let m1 = alice.encrypt_for("bob", b"first real msg").unwrap();
        assert_eq!(bob.decrypt_from("alice", &m1).unwrap(), b"first real msg");

        let bob_reply = bob.encrypt_for("alice", b"real reply").unwrap();
        let body_end = bob_reply.bytes.len() - MAC_LEN;
        let mut forged_proto =
            proto::SignalMessage::decode(&bob_reply.bytes[1..body_end]).unwrap();
        forged_proto.ratchet_key.as_mut().unwrap()[1] ^= 0xFF;
        let mut forged_bytes = vec![SIGNAL_VERSION_BYTE];
        forged_proto.encode(&mut forged_bytes).unwrap();
        forged_bytes.extend_from_slice(&bob_reply.bytes[body_end..]);
        let last = forged_bytes.len() - 1;
        forged_bytes[last] ^= 0xFF;
        let forged_reply = EncryptedEnvelope {
            kind: CiphertextKind::SignalMessage,
            bytes: forged_bytes,
        };

        assert!(alice.decrypt_from("bob", &forged_reply).is_err());
        assert_eq!(
            alice.decrypt_from("bob", &bob_reply).unwrap(),
            b"real reply"
        );
    }

    #[test]
    fn test_forged_same_chain_packet_does_not_consume_message_counter() {
        let mut alice = E2eeEngine::new("alice");
        let mut bob = E2eeEngine::new("bob");
        alice
            .establish_session("bob", &bob.public_bundle(None))
            .unwrap();

        let m1 = alice.encrypt_for("bob", b"first real msg").unwrap();
        assert_eq!(bob.decrypt_from("alice", &m1).unwrap(), b"first real msg");
        let bob_reply = bob.encrypt_for("alice", b"real reply").unwrap();
        assert_eq!(
            alice.decrypt_from("bob", &bob_reply).unwrap(),
            b"real reply"
        );

        let a1 = alice.encrypt_for("bob", b"a1").unwrap();
        let a2 = alice.encrypt_for("bob", b"a2").unwrap();
        assert_eq!(bob.decrypt_from("alice", &a1).unwrap(), b"a1");

        let mut forged_a2 = a2.clone();
        let last_a2 = forged_a2.bytes.len() - 1;
        forged_a2.bytes[last_a2] ^= 0x01;
        assert!(bob.decrypt_from("alice", &forged_a2).is_err());
        assert_eq!(bob.decrypt_from("alice", &a2).unwrap(), b"a2");
    }

    #[test]
    fn test_prekey_replay_rejected_with_and_without_opk() {
        for pre_key_id in [None, Some(1)] {
            let mut alice = E2eeEngine::new("alice");
            let mut bob = E2eeEngine::new("bob");
            alice
                .establish_session("bob", &bob.public_bundle(pre_key_id))
                .unwrap();

            let m1 = alice.encrypt_for("bob", b"initial secret").unwrap();
            let m2 = alice.encrypt_for("bob", b"second secret").unwrap();
            assert_eq!(bob.decrypt_from("alice", &m1).unwrap(), b"initial secret");

            assert!(bob.decrypt_from("alice", &m1).is_err());
            assert_eq!(bob.decrypt_from("alice", &m2).unwrap(), b"second secret");
            assert!(bob.decrypt_from("alice", &m2).is_err());
        }
    }

    #[test]
    fn test_forged_prekey_message_does_not_consume_one_time_prekey() {
        let mut alice = E2eeEngine::new("alice");
        let mut bob = E2eeEngine::new("bob");
        alice
            .establish_session("bob", &bob.public_bundle(Some(1)))
            .unwrap();

        let real_m1 = alice.encrypt_for("bob", b"real opk msg").unwrap();
        let mut forged_pk = proto::PreKeySignalMessage::decode(&real_m1.bytes[1..]).unwrap();
        let inner = forged_pk.message.as_mut().unwrap();
        let last = inner.len() - 1;
        inner[last] ^= 0xFF;
        let mut forged_bytes = vec![SIGNAL_VERSION_BYTE];
        forged_pk.encode(&mut forged_bytes).unwrap();
        let forged_m1 = EncryptedEnvelope {
            kind: CiphertextKind::PreKeySignalMessage,
            bytes: forged_bytes,
        };

        assert!(bob.decrypt_from("alice", &forged_m1).is_err());
        assert_eq!(
            bob.decrypt_from("alice", &real_m1).unwrap(),
            b"real opk msg"
        );
    }

    #[test]
    fn test_restored_session_keeps_prekey_continuity_and_replay_protection() {
        let mut alice = E2eeEngine::new("alice");
        let mut bob = E2eeEngine::new("bob");
        alice
            .establish_session("bob", &bob.public_bundle(None))
            .unwrap();

        let m1 = alice.encrypt_for("bob", b"before restart").unwrap();
        let m2 = alice.encrypt_for("bob", b"after restart").unwrap();
        assert_eq!(bob.decrypt_from("alice", &m1).unwrap(), b"before restart");

        let blob = bob.sessions["alice"].to_proto_bytes();
        let restored = RatchetSession::from_proto_bytes(&blob).unwrap();
        bob.sessions.insert("alice".into(), restored);

        assert!(bob.decrypt_from("alice", &m1).is_err());
        assert_eq!(bob.decrypt_from("alice", &m2).unwrap(), b"after restart");
    }

    #[test]
    fn test_curve25519_sign_verify_both_sign_bits() {
        let mut saw_zero = false;
        let mut saw_one = false;
        let msg = b"Zalo PC 26.11.12 Signal curve25519_sign test";
        for i in 0u8..40 {
            let mut seed = [i; 32];
            seed[0] = i.wrapping_mul(37);
            seed[31] = i.wrapping_mul(13);
            let kp = DhKeyPair::from_private(seed);
            let sig = kp.sign(msg);
            if (sig[63] & 0x80) == 0 {
                saw_zero = true;
            } else {
                saw_one = true;
            }
            assert!(curve25519_verify(&kp.public_key_33(), msg, &sig));
            assert!(curve25519_verify(&kp.public, msg, &sig));
            let mut bad_sig = sig;
            bad_sig[10] ^= 0x01;
            assert!(!curve25519_verify(&kp.public_key_33(), msg, &bad_sig));
            assert!(!curve25519_verify(&kp.public_key_33(), b"wrong msg", &sig));
        }
        assert!(saw_zero && saw_one, "expected both sign_bit=0 and sign_bit=1");
    }

    #[test]
    fn test_zalo_wire_b64_and_archived_previous_sessions_and_persistence() {
        let mut alice = E2eeEngine::from_zalo_seed_with_reg_id("10001", DEVICE_PC, 500);
        let bob = E2eeEngine::from_zalo_seed_with_reg_id("20002", DEVICE_MOBILE, 700);
        assert_eq!(alice.signed_pre_key_id, 501);
        assert!(alice.pre_keys.contains_key(&503));
        assert!(alice.pre_keys.contains_key(&522));
        assert_eq!(alice.pre_keys.len(), 20);

        let alice_clone = E2eeEngine::from_zalo_seed_with_reg_id("10001", DEVICE_PC, 500);
        assert_eq!(
            alice.identity.dh_identity.public,
            alice_clone.identity.dh_identity.public
        );

        let saved_json = bob.export_local_state_json().unwrap();
        let mut bob = E2eeEngine::from_local_state_json(&saved_json).unwrap();

        let peer_key = peer_device_key("20002", DEVICE_MOBILE);
        assert_eq!(parse_peer_device_key(&peer_key), Some(("20002", DEVICE_MOBILE)));
        let alice_key = peer_device_key("10001", DEVICE_PC);

        alice
            .establish_session(&peer_key, &bob.public_bundle(Some(703)))
            .unwrap();
        let s1_m1_b64 = alice.encrypt_wire_b64(&peer_key, b"session1 msg1").unwrap();
        let s1_m2_b64 = alice.encrypt_wire_b64(&peer_key, b"session1 msg2").unwrap();
        assert_eq!(
            EncryptedEnvelope::from_zalo_wire_b64(&s1_m1_b64).unwrap().kind,
            CiphertextKind::PreKeySignalMessage
        );
        assert_eq!(
            bob.decrypt_wire_b64(&alice_key, &s1_m1_b64).unwrap(),
            b"session1 msg1"
        );
        let s1_reply_b64 = bob.encrypt_wire_b64(&alice_key, b"session1 reply").unwrap();
        assert_eq!(
            EncryptedEnvelope::from_zalo_wire_b64(&s1_reply_b64).unwrap().kind,
            CiphertextKind::SignalMessage
        );
        assert_eq!(
            alice.decrypt_wire_b64(&peer_key, &s1_reply_b64).unwrap(),
            b"session1 reply"
        );
        let s1_late_sig_b64 = alice
            .encrypt_wire_b64(&peer_key, b"delayed on session1")
            .unwrap();

        alice
            .establish_session(&peer_key, &bob.public_bundle(Some(704)))
            .unwrap();
        let s2_m1_b64 = alice.encrypt_wire_b64(&peer_key, b"session2 msg1").unwrap();
        assert_eq!(
            bob.decrypt_wire_b64(&alice_key, &s2_m1_b64).unwrap(),
            b"session2 msg1"
        );
        assert_eq!(bob.sessions[&alice_key].previous_sessions.len(), 1);

        let proto_blob = bob.sessions[&alice_key].to_proto_bytes();
        let restored = RatchetSession::from_proto_bytes(&proto_blob).unwrap();
        assert_eq!(restored.previous_sessions.len(), 1);
        bob.sessions.insert(alice_key.clone(), restored);

        assert_eq!(
            bob.decrypt_wire_b64(&alice_key, &s1_late_sig_b64).unwrap(),
            b"delayed on session1"
        );
        assert_eq!(
            bob.decrypt_wire_b64(&alice_key, &s1_m2_b64).unwrap(),
            b"session1 msg2"
        );

        let sender_sk = GroupSenderKey::generate();
        let dist = sender_sk.distribution_bytes();
        alice.group_keys.insert("g1".into(), sender_sk);
        let mut bob_rec = GroupSenderKeyRecord::new();
        bob_rec.add_from_distribution(&dist).unwrap();
        bob.group_records.insert("g1".into(), bob_rec);
        let g_b64 = alice
            .encrypt_group_wire_b64("g1", b"group hello wire")
            .unwrap();
        assert_eq!(
            EncryptedEnvelope::from_zalo_wire_b64(&g_b64).unwrap().kind,
            CiphertextKind::SenderKeyMessage
        );
        assert_eq!(
            bob.decrypt_group_wire_b64("g1", &g_b64).unwrap(),
            b"group hello wire"
        );
    }

    #[test]
    fn test_libsignal_session_record_json_roundtrip() {
        let mut alice = E2eeEngine::new("alice");
        let mut bob = E2eeEngine::new("bob");
        alice
            .establish_session("bob", &bob.public_bundle(Some(1)))
            .unwrap();
        let m1 = alice.encrypt_for("bob", b"hello 1").unwrap();
        let m2 = alice.encrypt_for("bob", b"hello 2").unwrap();
        assert_eq!(bob.decrypt_from("alice", &m1).unwrap(), b"hello 1");

        let alice_json = alice.sessions["bob"].to_libsignal_record_json().unwrap();
        let bob_json = bob.sessions["alice"].to_libsignal_record_json().unwrap();

        let restored_alice = RatchetSession::from_libsignal_record_json(
            &alice_json,
            alice.identity.dh_identity.public,
            alice.identity.registration_id,
        )
        .unwrap();
        let restored_bob = RatchetSession::from_libsignal_record_json(
            &bob_json,
            bob.identity.dh_identity.public,
            bob.identity.registration_id,
        )
        .unwrap();
        alice.sessions.insert("bob".into(), restored_alice);
        bob.sessions.insert("alice".into(), restored_bob);

        assert_eq!(bob.decrypt_from("alice", &m2).unwrap(), b"hello 2");
        let r1 = bob.encrypt_for("alice", b"reply after json").unwrap();
        assert_eq!(
            alice.decrypt_from("bob", &r1).unwrap(),
            b"reply after json"
        );
    }

    #[test]
    fn test_version_byte_and_caps_enforcement() {
        assert!(is_supported_version(0x33));
        assert!(is_supported_version(0x43));
        assert!(is_supported_version(0x32));
        assert!(!is_supported_version(0x22));
        assert!(!is_supported_version(0x34));

        let mut sender = GroupSenderKey::generate();
        let mut receiver = GroupSenderKey::from_distribution(&sender.distribution_bytes()).unwrap();
        sender.iteration = MAX_SKIP + 1;
        let far_future = sender.encrypt(b"too far").unwrap();
        assert!(receiver.decrypt(&far_future).is_err());
        assert_eq!(receiver.iteration, 0);
        assert!(receiver.skipped_keys.is_empty());

        let mut rec = GroupSenderKeyRecord::new();
        for _ in 0..7 {
            let sk = GroupSenderKey::generate();
            rec.add_state(sk);
        }
        assert_eq!(rec.states.len(), MAX_SENDER_KEY_STATES);

        let mut alice = E2eeEngine::new("alice");
        let mut bob = E2eeEngine::new("bob");
        alice
            .establish_session("bob", &bob.public_bundle(None))
            .unwrap();
        for turn in 0..12 {
            let m = alice
                .encrypt_for("bob", format!("a->{turn}").as_bytes())
                .unwrap();
            assert_eq!(
                bob.decrypt_from("alice", &m).unwrap(),
                format!("a->{turn}").as_bytes()
            );
            let r = bob
                .encrypt_for("alice", format!("b->{turn}").as_bytes())
                .unwrap();
            assert_eq!(
                alice.decrypt_from("bob", &r).unwrap(),
                format!("b->{turn}").as_bytes()
            );
        }
        assert_eq!(
            bob.sessions["alice"].receiver_chains.len(),
            MAX_RECEIVER_CHAINS
        );
        assert_eq!(
            alice.sessions["bob"].receiver_chains.len(),
            MAX_RECEIVER_CHAINS
        );

        let bob_bundle = bob.public_bundle(None);
        for _ in 0..45 {
            alice.establish_session("bob", &bob_bundle).unwrap();
        }
        assert_eq!(
            alice.sessions["bob"].previous_sessions.len(),
            MAX_PREVIOUS_SESSIONS
        );
    }
}
