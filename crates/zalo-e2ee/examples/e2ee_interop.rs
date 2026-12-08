//! Interactive JSON-lines CLI bridge for live Node.js (`libsignal-protocol.static.js`) <-> Rust
//! `zalo-e2ee` interoperability verification (`scripts/verify_e2ee_interop.mjs`).

use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use zalo_e2ee::{
    compute_safety_number, compute_safety_number_raw, curve25519_sign, curve25519_verify,
    encode_djb_public_key, DhKeyPair, E2eeEngine, EncryptedEnvelope, GroupSenderKey,
    GroupSenderKeyRecord, PreKeyBundle, RatchetSession,
};

struct State {
    engines: HashMap<String, E2eeEngine>,
    group_senders: HashMap<String, GroupSenderKey>,
    group_receivers: HashMap<String, GroupSenderKeyRecord>,
}

fn b64_dec(v: &Value, field: &str) -> Result<Vec<u8>> {
    let s = v
        .get(field)
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("missing string field '{field}'"))?;
    B64.decode(s)
        .with_context(|| format!("decode base64 field '{field}'"))
}

fn b64_arr32(v: &Value, field: &str) -> Result<[u8; 32]> {
    let bytes = b64_dec(v, field)?;
    if bytes.len() != 32 {
        anyhow::bail!("field '{field}' expected 32 bytes, got {}", bytes.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn b64_arr64(v: &Value, field: &str) -> Result<[u8; 64]> {
    let bytes = b64_dec(v, field)?;
    if bytes.len() != 64 {
        anyhow::bail!("field '{field}' expected 64 bytes, got {}", bytes.len());
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn req_str<'a>(v: &'a Value, field: &str) -> Result<&'a str> {
    v.get(field)
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("missing string field '{field}'"))
}

fn req_u32(v: &Value, field: &str) -> Result<u32> {
    v.get(field)
        .and_then(|x| x.as_u64())
        .map(|n| n as u32)
        .ok_or_else(|| anyhow!("missing u32 field '{field}'"))
}

fn handle_cmd(st: &mut State, req: &Value) -> Result<Value> {
    let op = req_str(req, "op")?;
    match op {
        "curve_keygen" => {
            let kp = if req.get("priv_b64").is_some() {
                DhKeyPair::from_private(b64_arr32(req, "priv_b64")?)
            } else {
                DhKeyPair::generate()
            };
            Ok(json!({
                "pub33_b64": B64.encode(kp.public_key_33()),
                "pub32_b64": B64.encode(kp.public),
                "priv32_b64": B64.encode(kp.private),
            }))
        }
        "curve_sign" => {
            let priv32 = b64_arr32(req, "priv32_b64")?;
            let msg = b64_dec(req, "msg_b64")?;
            let sig = curve25519_sign(&priv32, &msg);
            Ok(json!({
                "sig_b64": B64.encode(sig),
                "sign_bit": (sig[63] >> 7) & 1,
            }))
        }
        "curve_verify" => {
            let pub_bytes = b64_dec(req, "pub_b64")?;
            let msg = b64_dec(req, "msg_b64")?;
            let sig = b64_arr64(req, "sig_b64")?;
            let valid = curve25519_verify(&pub_bytes, &msg, &sig);
            Ok(json!({ "valid": valid }))
        }
        "engine_new" => {
            let id = req_str(req, "id")?.to_string();
            let uid = req_str(req, "uid")?;
            let eng = if let Some(dev_id) = req.get("device_id").and_then(|x| x.as_u64()) {
                let reg_id = req.get("registration_id").and_then(|x| x.as_u64()).map(|x| x as u32);
                match reg_id {
                    Some(r) => E2eeEngine::from_zalo_seed_with_reg_id(uid, dev_id as u32, r),
                    None => E2eeEngine::from_zalo_seed(uid, dev_id as u32),
                }
            } else {
                E2eeEngine::new(uid)
            };
            let out = json!({
                "registration_id": eng.identity.registration_id,
                "identity_pub33_b64": B64.encode(eng.identity.public_key_33()),
                "identity_priv32_b64": B64.encode(eng.identity.dh_identity.private),
                "signed_pre_key_id": eng.signed_pre_key_id,
            });
            st.engines.insert(id, eng);
            Ok(out)
        }
        "engine_public_bundle" => {
            let id = req_str(req, "id")?;
            let eng = st.engines.get(id).ok_or_else(|| anyhow!("unknown engine {id}"))?;
            let opk_id = req
                .get("pre_key_id")
                .and_then(|x| x.as_u64())
                .map(|n| n as u32);
            let b = eng.public_bundle(opk_id);
            Ok(json!({
                "registration_id": b.registration_id,
                "identity_key_33_b64": B64.encode(b.identity_key_33()),
                "signed_pre_key_id": b.signed_pre_key_id,
                "signed_pre_key_33_b64": B64.encode(b.signed_pre_key_33()),
                "signed_pre_key_sig_b64": B64.encode(&b.signed_pre_key_signature),
                "pre_key_id": b.pre_key_id,
                "pre_key_33_b64": b.pre_key_33().map(|k| B64.encode(k)),
            }))
        }
        "engine_establish_session" => {
            let id = req_str(req, "id")?;
            let peer_id = req_str(req, "peer_id")?;
            let reg_id = req_u32(req, "registration_id")?;
            let ik = b64_dec(req, "identity_key_b64")?;
            let spk_id = req_u32(req, "signed_pre_key_id")?;
            let spk = b64_dec(req, "signed_pre_key_b64")?;
            let spk_sig = b64_dec(req, "signed_pre_key_sig_b64")?;
            let pk_id = req
                .get("pre_key_id")
                .and_then(|x| x.as_u64())
                .map(|n| n as u32);
            let pk = if req.get("pre_key_b64").and_then(|x| x.as_str()).is_some() {
                Some(b64_dec(req, "pre_key_b64")?)
            } else {
                None
            };
            let bundle = PreKeyBundle::from_wire_keys(
                reg_id,
                &ik,
                spk_id,
                &spk,
                spk_sig,
                pk_id,
                pk.as_deref(),
            )?;
            let eng = st
                .engines
                .get_mut(id)
                .ok_or_else(|| anyhow!("unknown engine {id}"))?;
            eng.establish_session(peer_id, &bundle)?;
            Ok(json!({ "ok": true }))
        }
        "engine_encrypt_wire_b64" => {
            let id = req_str(req, "id")?;
            let peer_id = req_str(req, "peer_id")?;
            let pt = b64_dec(req, "plaintext_b64")?;
            let eng = st
                .engines
                .get_mut(id)
                .ok_or_else(|| anyhow!("unknown engine {id}"))?;
            let wire_b64 = eng.encrypt_wire_b64(peer_id, &pt)?;
            let env = EncryptedEnvelope::from_zalo_wire_b64(&wire_b64)?;
            Ok(json!({
                "wire_b64": wire_b64,
                "wire_type": env.kind.wire_type_byte(),
                "body_b64": B64.encode(&env.bytes),
            }))
        }
        "engine_decrypt_wire_b64" => {
            let id = req_str(req, "id")?;
            let peer_id = req_str(req, "peer_id")?;
            let wire_b64 = req_str(req, "wire_b64")?;
            let eng = st
                .engines
                .get_mut(id)
                .ok_or_else(|| anyhow!("unknown engine {id}"))?;
            let pt = eng.decrypt_wire_b64(peer_id, wire_b64)?;
            Ok(json!({
                "plaintext_b64": B64.encode(&pt),
                "plaintext_utf8": String::from_utf8_lossy(&pt),
            }))
        }
        "engine_export_libsignal_session" => {
            let id = req_str(req, "id")?;
            let peer_id = req_str(req, "peer_id")?;
            let eng = st.engines.get(id).ok_or_else(|| anyhow!("unknown engine {id}"))?;
            let sess = eng
                .sessions
                .get(peer_id)
                .ok_or_else(|| anyhow!("no session for {peer_id}"))?;
            let record_json = sess.to_libsignal_record_json()?;
            Ok(json!({ "record_json": record_json }))
        }
        "engine_import_libsignal_session" => {
            let id = req_str(req, "id")?;
            let peer_id = req_str(req, "peer_id")?;
            let record_json = req_str(req, "record_json")?;
            let eng = st
                .engines
                .get_mut(id)
                .ok_or_else(|| anyhow!("unknown engine {id}"))?;
            let sess = RatchetSession::from_libsignal_record_json(
                record_json,
                eng.identity.dh_identity.public,
                eng.identity.registration_id,
            )?;
            eng.sessions.insert(peer_id.to_string(), sess);
            Ok(json!({ "ok": true }))
        }
        "group_sender_new" => {
            let id = req_str(req, "id")?.to_string();
            let sk = GroupSenderKey::generate();
            let dist = sk.distribution_bytes();
            let out = json!({
                "key_id": sk.key_id,
                "iteration": sk.iteration,
                "chain_key_b64": B64.encode(sk.chain_key),
                "signing_key_33_b64": B64.encode(encode_djb_public_key(&sk.sign_public)),
                "distribution_b64": B64.encode(&dist),
            });
            st.group_senders.insert(id, sk);
            Ok(out)
        }
        "group_sender_encrypt_wire_b64" => {
            let id = req_str(req, "id")?;
            let pt = b64_dec(req, "plaintext_b64")?;
            let sk = st
                .group_senders
                .get_mut(id)
                .ok_or_else(|| anyhow!("unknown group sender {id}"))?;
            let wire_b64 = sk.encrypt_wire_b64(&pt)?;
            Ok(json!({ "wire_b64": wire_b64 }))
        }
        "group_receiver_process_dist" => {
            let id = req_str(req, "id")?.to_string();
            let dist = b64_dec(req, "distribution_b64")?;
            let rec = st.group_receivers.entry(id).or_default();
            rec.add_from_distribution(&dist)?;
            let active = rec.active_state().unwrap();
            Ok(json!({
                "key_id": active.key_id,
                "iteration": active.iteration,
                "states_count": rec.states.len(),
            }))
        }
        "group_receiver_decrypt_wire_b64" => {
            let id = req_str(req, "id")?;
            let wire_b64 = req_str(req, "wire_b64")?;
            let env = EncryptedEnvelope::from_zalo_wire_b64(wire_b64)?;
            let rec = st
                .group_receivers
                .get_mut(id)
                .ok_or_else(|| anyhow!("unknown group receiver {id}"))?;
            let pt = rec.decrypt(&env.bytes)?;
            Ok(json!({
                "plaintext_b64": B64.encode(&pt),
                "plaintext_utf8": String::from_utf8_lossy(&pt),
            }))
        }
        "safety_number" => {
            let local_uid = req_str(req, "local_uid")?;
            let local_ik = b64_dec(req, "local_ik_b64")?;
            let remote_uid = req_str(req, "remote_uid")?;
            let remote_ik = b64_dec(req, "remote_ik_b64")?;
            let raw = compute_safety_number_raw(local_uid, &local_ik, remote_uid, &remote_ik)?;
            let local_32 = zalo_e2ee::decode_djb_public_key(&local_ik)?;
            let remote_32 = zalo_e2ee::decode_djb_public_key(&remote_ik)?;
            let grouped = compute_safety_number(local_uid, &local_32, remote_uid, &remote_32);
            Ok(json!({
                "raw": raw,
                "grouped": grouped,
            }))
        }
        other => anyhow::bail!("unknown op '{other}'"),
    }
}

fn main() {
    let mut state = State {
        engines: HashMap::new(),
        group_senders: HashMap::new(),
        group_receivers: HashMap::new(),
    };
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => match handle_cmd(&mut state, &req) {
                Ok(data) => json!({ "ok": true, "data": data }),
                Err(err) => json!({ "ok": false, "error": format!("{err:#}") }),
            },
            Err(err) => json!({ "ok": false, "error": format!("invalid json: {err}") }),
        };
        writeln!(stdout, "{resp}").unwrap();
        stdout.flush().unwrap();
    }
}
