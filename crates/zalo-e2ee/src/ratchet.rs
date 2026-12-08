//! Signal Protocol v3 cryptographic core: X3DH, Double Ratchet, Group Sender Keys, Safety Numbers.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes::Aes256;
use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use prost::Message as ProstMessage;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::collections::HashMap;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::proto;

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const SIGNAL_VERSION_BYTE: u8 = 0x33; // Version 3 (current=3, min=3)
const MAC_LEN: usize = 8;
const MAX_SKIP: u32 = 2000;
const INFO_WHISPER_TEXT: &[u8] = b"WhisperText";
const INFO_WHISPER_RATCHET: &[u8] = b"WhisperRatchet";
const INFO_WHISPER_MESSAGE_KEYS: &[u8] = b"WhisperMessageKeys";
const INFO_SENDER_KEY: &[u8] = b"WhisperGroup";

#[derive(Clone, Serialize, Deserialize)]
pub struct DhKeyPair {
    pub public: [u8; 32],
    pub private: [u8; 32],
}

impl DhKeyPair {
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self {
            public: public.to_bytes(),
            private: secret.to_bytes(),
        }
    }

    pub fn diffie_hellman(&self, remote_pub: &[u8; 32]) -> [u8; 32] {
        let secret = StaticSecret::from(self.private);
        let remote = PublicKey::from(*remote_pub);
        secret.diffie_hellman(&remote).to_bytes()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct LocalIdentity {
    pub registration_id: u32,
    pub dh_identity: DhKeyPair,
    pub sign_public: [u8; 32],
    pub sign_private: [u8; 32],
}

impl LocalIdentity {
    pub fn generate() -> Self {
        let mut rng = OsRng;
        let reg_id = (rng.next_u32() & 0x3FFF).max(1);
        let dh_identity = DhKeyPair::generate();
        let signing = SigningKey::generate(&mut rng);
        Self {
            registration_id: reg_id,
            dh_identity,
            sign_public: signing.verifying_key().to_bytes(),
            sign_private: signing.to_bytes(),
        }
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let sk = SigningKey::from_bytes(&self.sign_private);
        sk.sign(msg).to_bytes()
    }

    pub fn verify(sign_public: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(sign_public) else {
            return false;
        };
        let signature = Signature::from_bytes(sig);
        vk.verify(msg, &signature).is_ok()
    }
}

/// Public PreKey Bundle advertised by a peer to establish an X3DH session.
#[derive(Clone, Serialize, Deserialize)]
pub struct PreKeyBundle {
    pub registration_id: u32,
    pub identity_key: [u8; 32],
    pub identity_sign_key: [u8; 32],
    pub signed_pre_key_id: u32,
    pub signed_pre_key: [u8; 32],
    pub signed_pre_key_signature: Vec<u8>,
    pub pre_key_id: Option<u32>,
    pub pre_key: Option<[u8; 32]>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DerivedMessageKeys {
    pub cipher_key: [u8; 32],
    pub mac_key: [u8; 32],
    pub iv: [u8; 16],
}

fn hkdf_derive(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    hk.expand(info, out)
        .map_err(|_| anyhow!("HKDF expand failed"))
}

fn kdf_root(root_key: &[u8; 32], dh_out: &[u8; 32]) -> Result<([u8; 32], [u8; 32])> {
    let mut okm = [0u8; 64];
    hkdf_derive(root_key, dh_out, INFO_WHISPER_RATCHET, &mut okm)?;
    let mut new_rk = [0u8; 32];
    let mut new_ck = [0u8; 32];
    new_rk.copy_from_slice(&okm[..32]);
    new_ck.copy_from_slice(&okm[32..64]);
    Ok((new_rk, new_ck))
}

fn kdf_chain(chain_key: &[u8; 32]) -> Result<([u8; 32], DerivedMessageKeys)> {
    let mut mac_msg = <HmacSha256 as Mac>::new_from_slice(chain_key)?;
    mac_msg.update(&[0x01]);
    let msg_seed = mac_msg.finalize().into_bytes();

    let mut mac_next = <HmacSha256 as Mac>::new_from_slice(chain_key)?;
    mac_next.update(&[0x02]);
    let next_ck_bytes = mac_next.finalize().into_bytes();
    let mut next_ck = [0u8; 32];
    next_ck.copy_from_slice(&next_ck_bytes);

    let mut okm = [0u8; 80];
    hkdf_derive(&[0u8; 32], &msg_seed, INFO_WHISPER_MESSAGE_KEYS, &mut okm)?;
    let mut cipher_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    let mut iv = [0u8; 16];
    cipher_key.copy_from_slice(&okm[..32]);
    mac_key.copy_from_slice(&okm[32..64]);
    iv.copy_from_slice(&okm[64..80]);

    Ok((
        next_ck,
        DerivedMessageKeys {
            cipher_key,
            mac_key,
            iv,
        },
    ))
}

fn compute_signal_mac(
    mac_key: &[u8; 32],
    sender_ik: &[u8],
    receiver_ik: &[u8],
    serialized_body: &[u8],
) -> Result<[u8; MAC_LEN]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(mac_key)?;
    mac.update(sender_ik);
    mac.update(receiver_ik);
    mac.update(serialized_body);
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CiphertextKind {
    SignalMessage,
    PreKeySignalMessage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub kind: CiphertextKind,
    pub bytes: Vec<u8>,
}

impl RatchetSession {
    /// Alice initializes an X3DH session from Bob's PreKeyBundle.
    pub fn init_alice(local: &LocalIdentity, bundle: &PreKeyBundle) -> Result<Self> {
        if bundle.signed_pre_key_signature.len() != 64 {
            bail!("invalid signed prekey signature length");
        }
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&bundle.signed_pre_key_signature);
        if !LocalIdentity::verify(&bundle.identity_sign_key, &bundle.signed_pre_key, &sig) {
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
        hkdf_derive(&[0u8; 32], &master_secret, INFO_WHISPER_TEXT, &mut okm)?;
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
            },
            receiver_chains: Vec::new(),
            pending_pre_key: Some((
                bundle.pre_key_id,
                bundle.signed_pre_key_id,
                ephemeral.public,
            )),
            alice_base_key: Some(ephemeral.public),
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
        hkdf_derive(&[0u8; 32], &master_secret, INFO_WHISPER_TEXT, &mut okm)?;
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
            },
            receiver_chains: Vec::new(),
            pending_pre_key: None,
            alice_base_key: Some(alice_base_key),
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
            ratchet_key: Some(self.sender_chain.ratchet_pub.to_vec()),
            counter: Some(counter),
            previous_counter: Some(self.previous_counter),
            ciphertext: Some(ct),
        };

        let mut body = Vec::with_capacity(1 + sig_msg.encoded_len() + MAC_LEN);
        body.push(SIGNAL_VERSION_BYTE);
        sig_msg.encode(&mut body)?;
        let mac = compute_signal_mac(
            &msg_keys.mac_key,
            &self.local_identity_pub,
            &self.remote_identity_pub,
            &body,
        )?;
        body.extend_from_slice(&mac);

        if let Some((pre_key_id, signed_pre_key_id, base_key)) = self.pending_pre_key {
            let pk_msg = proto::PreKeySignalMessage {
                registration_id: Some(self.local_registration_id),
                pre_key_id,
                signed_pre_key_id: Some(signed_pre_key_id),
                base_key: Some(base_key.to_vec()),
                identity_key: Some(self.local_identity_pub.to_vec()),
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
        if wire.len() < 1 + MAC_LEN || wire[0] != SIGNAL_VERSION_BYTE {
            bail!("invalid SignalMessage framing or version");
        }
        let body_end = wire.len() - MAC_LEN;
        let body = &wire[..body_end];
        let provided_mac = &wire[body_end..];
        let proto_msg = proto::SignalMessage::decode(&body[1..]).context("decode SignalMessage")?;

        let rk_vec = proto_msg
            .ratchet_key
            .ok_or_else(|| anyhow!("missing ratchet_key"))?;
        if rk_vec.len() != 32 {
            bail!("invalid ratchet_key len");
        }
        let mut remote_ratchet_pub = [0u8; 32];
        remote_ratchet_pub.copy_from_slice(&rk_vec);
        let counter = proto_msg.counter.unwrap_or(0);
        let ciphertext = proto_msg
            .ciphertext
            .ok_or_else(|| anyhow!("missing ciphertext"))?;

        let mut candidate = self.clone();
        candidate.pending_pre_key = None;

        let chain_idx = if let Some(idx) = candidate
            .receiver_chains
            .iter()
            .position(|c| c.ratchet_pub == remote_ratchet_pub)
        {
            idx
        } else {
            candidate.dh_ratchet_step(&remote_ratchet_pub)?;
            candidate.receiver_chains.len() - 1
        };

        let msg_keys = {
            let chain = &mut candidate.receiver_chains[chain_idx];
            if let Some(skipped) = chain.skipped_keys.remove(&counter) {
                skipped
            } else if counter < chain.index {
                bail!("duplicate or already-consumed message counter {counter}");
            } else {
                let gap = counter - chain.index;
                if gap > MAX_SKIP {
                    bail!("message counter gap {gap} exceeds MAX_SKIP");
                }
                while chain.index < counter {
                    let (next_ck, mk) = kdf_chain(&chain.chain_key)?;
                    chain.skipped_keys.insert(chain.index, mk);
                    chain.chain_key = next_ck;
                    chain.index += 1;
                }
                let (next_ck, mk) = kdf_chain(&chain.chain_key)?;
                chain.chain_key = next_ck;
                chain.index += 1;
                mk
            }
        };

        let expected_mac = compute_signal_mac(
            &msg_keys.mac_key,
            &candidate.remote_identity_pub,
            &candidate.local_identity_pub,
            body,
        )?;
        let mac_diff = expected_mac
            .iter()
            .zip(provided_mac.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if mac_diff != 0 {
            bail!("SignalMessage MAC verification failed");
        }

        let plaintext = Aes256CbcDec::new((&msg_keys.cipher_key).into(), (&msg_keys.iv).into())
            .decrypt_padded_vec_mut::<Pkcs7>(&ciphertext)
            .map_err(|e| anyhow!("SignalMessage AES decrypt failed: {e:?}"))?;

        *self = candidate;
        Ok(plaintext)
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

        self.previous_counter = self.sender_chain.index;
        self.root_key = rk2;
        self.receiver_chains.push(RatchetChain {
            ratchet_pub: *remote_ratchet_pub,
            ratchet_priv: None,
            chain_key: recv_ck,
            index: 0,
            skipped_keys: HashMap::new(),
        });
        if self.receiver_chains.len() > 8 {
            self.receiver_chains.remove(0);
        }
        self.sender_chain = RatchetChain {
            ratchet_pub: new_sender_kp.public,
            ratchet_priv: Some(new_sender_kp.private),
            chain_key: send_ck,
            index: 0,
            skipped_keys: HashMap::new(),
        };
        Ok(())
    }

    /// Serialize session into `RecordStructure` protobuf blob for `e2ee_session` table.
    pub fn to_proto_bytes(&self) -> Vec<u8> {
        let to_chain = |c: &RatchetChain| proto::Chain {
            sender_ratchet_key: Some(c.ratchet_pub.to_vec()),
            sender_ratchet_key_private: c.ratchet_priv.map(|p| p.to_vec()),
            chain_key: Some(proto::ChainKey {
                index: Some(c.index),
                key: Some(c.chain_key.to_vec()),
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
        let sess = proto::SessionStructure {
            session_version: Some(3),
            local_identity_public: Some(self.local_identity_pub.to_vec()),
            remote_identity_public: Some(self.remote_identity_pub.to_vec()),
            root_key: Some(self.root_key.to_vec()),
            previous_counter: Some(self.previous_counter),
            sender_chain: Some(to_chain(&self.sender_chain)),
            receiver_chains: self.receiver_chains.iter().map(to_chain).collect(),
            pending_pre_key: self.pending_pre_key.map(|(pk, spk, base)| proto::PendingPreKey {
                pre_key_id: pk,
                signed_pre_key_id: Some(spk as i32),
                base_key: Some(base.to_vec()),
            }),
            remote_registration_id: Some(self.remote_registration_id),
            local_registration_id: Some(self.local_registration_id),
            needs_refresh: Some(false),
            alice_base_key: self.alice_base_key.map(|k| k.to_vec()),
        };
        let rec = proto::RecordStructure {
            current_session: Some(sess),
            previous_sessions: vec![],
        };
        rec.encode_to_vec()
    }

    pub fn from_proto_bytes(bytes: &[u8]) -> Result<Self> {
        let rec = proto::RecordStructure::decode(bytes).context("decode RecordStructure")?;
        let s = rec
            .current_session
            .ok_or_else(|| anyhow!("RecordStructure missing current_session"))?;
        let to_arr32 = |v: Option<Vec<u8>>, name: &str| -> Result<[u8; 32]> {
            let v = v.ok_or_else(|| anyhow!("missing {name}"))?;
            if v.len() != 32 {
                bail!("invalid {name} len");
            }
            let mut a = [0u8; 32];
            a.copy_from_slice(&v);
            Ok(a)
        };
        let from_chain = |c: proto::Chain| -> Result<RatchetChain> {
            let ck = c.chain_key.ok_or_else(|| anyhow!("missing chain_key"))?;
            let mut skipped = HashMap::new();
            for mk in c.message_keys {
                let mut cipher_key = [0u8; 32];
                let mut mac_key = [0u8; 32];
                let mut iv = [0u8; 16];
                cipher_key.copy_from_slice(&mk.cipher_key.unwrap_or_default());
                mac_key.copy_from_slice(&mk.mac_key.unwrap_or_default());
                iv.copy_from_slice(&mk.iv.unwrap_or_default());
                skipped.insert(
                    mk.index.unwrap_or(0),
                    DerivedMessageKeys {
                        cipher_key,
                        mac_key,
                        iv,
                    },
                );
            }
            Ok(RatchetChain {
                ratchet_pub: to_arr32(c.sender_ratchet_key, "ratchet_pub")?,
                ratchet_priv: c
                    .sender_ratchet_key_private
                    .map(|v| to_arr32(Some(v), "ratchet_priv"))
                    .transpose()?,
                chain_key: to_arr32(ck.key, "chain_key")?,
                index: ck.index.unwrap_or(0),
                skipped_keys: skipped,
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
                to_arr32(ppk.base_key, "base_key")?,
            ))
        } else {
            None
        };
        let alice_base_key = s
            .alice_base_key
            .map(|v| to_arr32(Some(v), "alice_base_key"))
            .transpose()?;
        Ok(Self {
            local_registration_id: s.local_registration_id.unwrap_or(0),
            remote_registration_id: s.remote_registration_id.unwrap_or(0),
            local_identity_pub: to_arr32(s.local_identity_public, "local_identity_public")?,
            remote_identity_pub: to_arr32(s.remote_identity_public, "remote_identity_public")?,
            root_key: to_arr32(s.root_key, "root_key")?,
            previous_counter: s.previous_counter.unwrap_or(0),
            sender_chain,
            receiver_chains,
            pending_pre_key,
            alice_base_key,
        })
    }
}

/// Group E2EE Sender Key state (matching `SenderKeyMessage` & `SenderKeyDistributionMessage`).
#[derive(Clone, Serialize, Deserialize)]
pub struct GroupSenderKey {
    pub key_id: u32,
    pub iteration: u32,
    pub chain_key: [u8; 32],
    pub sign_public: [u8; 32],
    pub sign_private: Option<[u8; 32]>,
}

impl GroupSenderKey {
    pub fn generate() -> Self {
        let mut rng = OsRng;
        let key_id = rng.next_u32();
        let mut chain_key = [0u8; 32];
        rng.fill_bytes(&mut chain_key);
        let signing = SigningKey::generate(&mut rng);
        Self {
            key_id,
            iteration: 0,
            chain_key,
            sign_public: signing.verifying_key().to_bytes(),
            sign_private: Some(signing.to_bytes()),
        }
    }

    pub fn distribution_bytes(&self) -> Vec<u8> {
        let msg = proto::SenderKeyDistributionMessage {
            id: Some(self.key_id),
            iteration: Some(self.iteration),
            chain_key: Some(self.chain_key.to_vec()),
            signing_key: Some(self.sign_public.to_vec()),
        };
        let mut out = vec![SIGNAL_VERSION_BYTE];
        msg.encode(&mut out).expect("encode distribution");
        out
    }

    pub fn from_distribution(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes[0] != SIGNAL_VERSION_BYTE {
            bail!("invalid SenderKeyDistributionMessage");
        }
        let d = proto::SenderKeyDistributionMessage::decode(&bytes[1..])?;
        let mut ck = [0u8; 32];
        let mut sp = [0u8; 32];
        ck.copy_from_slice(d.chain_key.as_deref().ok_or_else(|| anyhow!("missing ck"))?);
        sp.copy_from_slice(d.signing_key.as_deref().ok_or_else(|| anyhow!("missing sk"))?);
        Ok(Self {
            key_id: d.id.unwrap_or(0),
            iteration: d.iteration.unwrap_or(0),
            chain_key: ck,
            sign_public: sp,
            sign_private: None,
        })
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let priv_bytes = self
            .sign_private
            .ok_or_else(|| anyhow!("cannot encrypt with receiver-only sender key"))?;
        let (next_ck, cipher_key, iv) = derive_sender_key_step(&self.chain_key)?;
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
        let sk = SigningKey::from_bytes(&priv_bytes);
        let sig = sk.sign(&out);
        out.extend_from_slice(&sig.to_bytes());
        Ok(out)
    }

    pub fn decrypt(&mut self, wire: &[u8]) -> Result<Vec<u8>> {
        if wire.len() < 1 + 64 || wire[0] != SIGNAL_VERSION_BYTE {
            bail!("invalid SenderKeyMessage");
        }
        let body_end = wire.len() - 64;
        let body = &wire[..body_end];
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&wire[body_end..]);
        if !LocalIdentity::verify(&self.sign_public, body, &sig) {
            bail!("SenderKeyMessage signature invalid");
        }
        let msg = proto::SenderKeyMessage::decode(&body[1..])?;
        let target_iter = msg.iteration.unwrap_or(0);
        if target_iter < self.iteration {
            bail!("stale sender key iteration");
        }
        while self.iteration < target_iter {
            let (next_ck, _, _) = derive_sender_key_step(&self.chain_key)?;
            self.chain_key = next_ck;
            self.iteration += 1;
        }
        let (next_ck, cipher_key, iv) = derive_sender_key_step(&self.chain_key)?;
        self.chain_key = next_ck;
        self.iteration += 1;
        let ct = msg.ciphertext.ok_or_else(|| anyhow!("missing ciphertext"))?;
        Aes256CbcDec::new((&cipher_key).into(), (&iv).into())
            .decrypt_padded_vec_mut::<Pkcs7>(&ct)
            .map_err(|e| anyhow!("SenderKey decrypt failed: {e:?}"))
    }
}

fn derive_sender_key_step(chain_key: &[u8; 32]) -> Result<([u8; 32], [u8; 32], [u8; 16])> {
    let mut m1 = <HmacSha256 as Mac>::new_from_slice(chain_key)?;
    m1.update(&[0x01]);
    let seed = m1.finalize().into_bytes();

    let mut m2 = <HmacSha256 as Mac>::new_from_slice(chain_key)?;
    m2.update(&[0x02]);
    let next_bytes = m2.finalize().into_bytes();
    let mut next_ck = [0u8; 32];
    next_ck.copy_from_slice(&next_bytes);

    let mut okm = [0u8; 48];
    hkdf_derive(&[0u8; 32], &seed, INFO_SENDER_KEY, &mut okm)?;
    let mut ck = [0u8; 32];
    let mut iv = [0u8; 16];
    ck.copy_from_slice(&okm[..32]);
    iv.copy_from_slice(&okm[32..48]);
    Ok((next_ck, ck, iv))
}

/// Signal Safety Number (60-digit symmetric fingerprint, order-independent between Alice and Bob).
pub fn compute_safety_number(
    local_uid: &str,
    local_ik: &[u8; 32],
    remote_uid: &str,
    remote_ik: &[u8; 32],
) -> String {
    let fp_local = logical_fingerprint(local_uid, local_ik);
    let fp_remote = logical_fingerprint(remote_uid, remote_ik);
    let (first, second) = if fp_local <= fp_remote {
        (fp_local, fp_remote)
    } else {
        (fp_remote, fp_local)
    };
    format!("{} {}", encode_30_digits(&first), encode_30_digits(&second))
}

fn logical_fingerprint(uid: &str, ik: &[u8; 32]) -> [u8; 32] {
    let mut hash = {
        let mut h = Sha512::new();
        h.update(&[0u8, 0u8]); // version 0
        h.update(ik);
        h.update(uid.as_bytes());
        h.finalize()
    };
    for _ in 0..5199 {
        let mut h = Sha512::new();
        h.update(&hash);
        h.update(ik);
        hash = h.finalize();
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash[..32]);
    out
}

fn encode_30_digits(bytes: &[u8; 32]) -> String {
    let mut groups = Vec::with_capacity(6);
    for chunk in bytes[..30].chunks_exact(5) {
        let val = ((chunk[0] as u64) << 32)
            | ((chunk[1] as u64) << 24)
            | ((chunk[2] as u64) << 16)
            | ((chunk[3] as u64) << 8)
            | (chunk[4] as u64);
        groups.push(format!("{:05}", val % 100_000));
    }
    groups.join(" ")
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
}

impl E2eeEngine {
    pub fn new(local_uid: impl Into<String>) -> Self {
        let identity = LocalIdentity::generate();
        let signed_pre_key = DhKeyPair::generate();
        let signed_pre_key_sig = identity.sign(&signed_pre_key.public);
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
        }
    }

    pub fn public_bundle(&self, pre_key_id: Option<u32>) -> PreKeyBundle {
        let (pk_id, pk) = pre_key_id
            .and_then(|id| self.pre_keys.get(&id).map(|kp| (Some(id), Some(kp.public))))
            .unwrap_or((None, None));
        PreKeyBundle {
            registration_id: self.identity.registration_id,
            identity_key: self.identity.dh_identity.public,
            identity_sign_key: self.identity.sign_public,
            signed_pre_key_id: self.signed_pre_key_id,
            signed_pre_key: self.signed_pre_key.public,
            signed_pre_key_signature: self.signed_pre_key_sig.to_vec(),
            pre_key_id: pk_id,
            pre_key: pk,
        }
    }

    pub fn establish_session(&mut self, peer_id: &str, bundle: &PreKeyBundle) -> Result<()> {
        let sess = RatchetSession::init_alice(&self.identity, bundle)?;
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
                if envelope.bytes.is_empty() || envelope.bytes[0] != SIGNAL_VERSION_BYTE {
                    bail!("invalid PreKeySignalMessage version");
                }
                let pk_msg = proto::PreKeySignalMessage::decode(&envelope.bytes[1..])
                    .context("decode PreKeySignalMessage")?;
                let remote_ik_bytes = pk_msg
                    .identity_key
                    .as_deref()
                    .ok_or_else(|| anyhow!("missing identity_key"))?;
                if remote_ik_bytes.len() != 32 {
                    bail!("invalid identity_key len");
                }
                let mut remote_ik = [0u8; 32];
                remote_ik.copy_from_slice(remote_ik_bytes);

                let base_key_bytes = pk_msg
                    .base_key
                    .as_deref()
                    .ok_or_else(|| anyhow!("missing base_key"))?;
                if base_key_bytes.len() != 32 {
                    bail!("invalid base_key len");
                }
                let mut base_key = [0u8; 32];
                base_key.copy_from_slice(base_key_bytes);

                let inner = pk_msg
                    .message
                    .ok_or_else(|| anyhow!("missing inner SignalMessage"))?;

                if let Some(sess) = self.sessions.get_mut(peer_id) {
                    if sess.remote_identity_pub == remote_ik
                        && sess.alice_base_key == Some(base_key)
                    {
                        return sess.decrypt_signal_message(&inner);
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
                self.sessions.insert(peer_id.to_string(), sess);
                Ok(pt)
            }
            CiphertextKind::SignalMessage => {
                let sess = self
                    .sessions
                    .get_mut(peer_id)
                    .ok_or_else(|| anyhow!("no E2EE session for {peer_id}"))?;
                sess.decrypt_signal_message(&envelope.bytes)
            }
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
        let m1 = alice.encrypt_for("bob", b"Chao Bob! Tin nhan E2EE so 1").unwrap();
        let m2 = alice.encrypt_for("bob", b"Tin nhan so 2 (den sau)").unwrap();
        let m3 = alice.encrypt_for("bob", b"Tin nhan so 3 (den truoc)").unwrap();
        assert_eq!(m1.kind, CiphertextKind::PreKeySignalMessage);

        // Bob decrypts m1 first to establish session
        assert_eq!(bob.decrypt_from("alice", &m1).unwrap(), b"Chao Bob! Tin nhan E2EE so 1");
        // Now Bob decrypts m3 BEFORE m2 (out-of-order!)
        let m3_inner = EncryptedEnvelope {
            kind: CiphertextKind::SignalMessage,
            bytes: proto::PreKeySignalMessage::decode(&m3.bytes[1..]).unwrap().message.unwrap(),
        };
        let m2_inner = EncryptedEnvelope {
            kind: CiphertextKind::SignalMessage,
            bytes: proto::PreKeySignalMessage::decode(&m2.bytes[1..]).unwrap().message.unwrap(),
        };
        assert_eq!(bob.decrypt_from("alice", &m3_inner).unwrap(), b"Tin nhan so 3 (den truoc)");
        assert_eq!(bob.decrypt_from("alice", &m2_inner).unwrap(), b"Tin nhan so 2 (den sau)");

        // Bob replies -> triggers DH ratchet step!
        let r1 = bob.encrypt_for("alice", b"Xin chao Alice! Ratchet buoc 1").unwrap();
        assert_eq!(r1.kind, CiphertextKind::SignalMessage);
        assert_eq!(alice.decrypt_from("bob", &r1).unwrap(), b"Xin chao Alice! Ratchet buoc 1");

        // Alice replies again -> second DH ratchet step!
        let a2 = alice.encrypt_for("bob", b"Ratchet buoc 2 thanh cong!").unwrap();
        assert_eq!(a2.kind, CiphertextKind::SignalMessage);
        assert_eq!(bob.decrypt_from("alice", &a2).unwrap(), b"Ratchet buoc 2 thanh cong!");

        // Safety numbers MUST match identically on both ends!
        let sn_a = alice.safety_number_for("bob").unwrap();
        let sn_b = bob.safety_number_for("alice").unwrap();
        assert_eq!(sn_a, sn_b);
        assert_eq!(sn_a.split_whitespace().count(), 12);

        // Protobuf serialization roundtrip of RatchetSession
        let blob = alice.sessions["bob"].to_proto_bytes();
        let restored = RatchetSession::from_proto_bytes(&blob).unwrap();
        assert_eq!(restored.root_key, alice.sessions["bob"].root_key);
    }

    #[test]
    fn test_group_sender_key_e2ee() {
        let mut sender = GroupSenderKey::generate();
        let dist = sender.distribution_bytes();
        let mut receiver = GroupSenderKey::from_distribution(&dist).unwrap();

        let ct1 = sender.encrypt(b"Nhom Zalo E2EE 1").unwrap();
        let ct2 = sender.encrypt(b"Nhom Zalo E2EE 2").unwrap();
        assert_eq!(receiver.decrypt(&ct1).unwrap(), b"Nhom Zalo E2EE 1");
        assert_eq!(receiver.decrypt(&ct2).unwrap(), b"Nhom Zalo E2EE 2");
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
            ratchet_key: Some(vec![0x42; 32]),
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
        let mut forged_proto = proto::SignalMessage::decode(&bob_reply.bytes[1..body_end]).unwrap();
        forged_proto.ratchet_key.as_mut().unwrap()[0] ^= 0xFF;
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
        assert_eq!(alice.decrypt_from("bob", &bob_reply).unwrap(), b"real reply");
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
        assert_eq!(alice.decrypt_from("bob", &bob_reply).unwrap(), b"real reply");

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
        assert_eq!(bob.decrypt_from("alice", &real_m1).unwrap(), b"real opk msg");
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
}
