//! Exact Zalo PC 26.11.12 wire cryptography:
//! - `ParamsEncryptor` (zcid, zcid_ext, enc_ver=v2, AES-256-CBC zero-IV PKCS7)
//! - `PasswordCipher` (SHA-256 salted key derivation + reversed password AES-256-CBC)
//! - `ZpwSekCipher` (Base64 zpw_sek AES-128/256-CBC zero-IV PKCS7 for authenticated calls)
//! - `sign_key` (`md5("zsecure" + action + sorted_param_values)`)
//! - `decrypt_socket_payload` (encrypt 0/1/2/3 with AES-GCM 16-byte IV + 16-byte AAD + zlib inflate)
//! - `AesCbcFieldCipher` (local SQLite sensitive column encryption)

use aes::cipher::consts::U16;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes::{Aes128, Aes256};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::AesGcm;
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use md5::{Digest as Md5Digest, Md5};
use rand::Rng;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::io::{Read, Write};

use crate::constants::{encrypt_type, zsecure_keys};

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type Aes128Gcm16 = AesGcm<Aes128, U16>;
type Aes256Gcm16 = AesGcm<Aes256, U16>;

const ZERO_IV: [u8; 16] = [0u8; 16];

/// Compute Zalo API `signkey = md5("zsecure" + action + concat(sorted values by key))`.
pub fn sign_key(action: &str, params: &BTreeMap<String, String>) -> String {
    let mut s = String::with_capacity(64 + params.len() * 16);
    s.push_str("zsecure");
    s.push_str(action);
    for val in params.values() {
        s.push_str(val);
    }
    md5_hex(s.as_bytes())
}

pub fn md5_hex(data: &[u8]) -> String {
    let mut hasher = Md5::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn split_even_odd(s: &str) -> (Vec<char>, Vec<char>) {
    let mut even = Vec::with_capacity((s.len() + 1) / 2);
    let mut odd = Vec::with_capacity(s.len() / 2);
    for (i, ch) in s.chars().enumerate() {
        if i % 2 == 0 {
            even.push(ch);
        } else {
            odd.push(ch);
        }
    }
    (even, odd)
}

pub fn random_hex_string(min_len: usize, max_len: usize) -> String {
    let mut rng = rand::thread_rng();
    let len = if max_len > min_len {
        rng.gen_range(min_len..=max_len)
    } else {
        min_len
    };
    const HEX: &[u8] = b"0123456789abcdef";
    (0..len)
        .map(|_| HEX[rng.gen_range(0..HEX.len())] as char)
        .collect()
}

/// Raw AES-128/256-CBC encrypt with PKCS7 padding.
pub fn aes_cbc_encrypt_bytes(key: &[u8], iv: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>> {
    match key.len() {
        16 => Ok(Aes128CbcEnc::new(key.into(), iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext)),
        32 => Ok(Aes256CbcEnc::new(key.into(), iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext)),
        n => bail!("unsupported AES-CBC key length: {n} (expected 16 or 32)"),
    }
}

/// Raw AES-128/256-CBC decrypt with PKCS7 padding.
pub fn aes_cbc_decrypt_bytes(key: &[u8], iv: &[u8; 16], ciphertext: &[u8]) -> Result<Vec<u8>> {
    match key.len() {
        16 => Aes128CbcDec::new(key.into(), iv.into())
            .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
            .map_err(|e| anyhow!("AES-128-CBC decrypt failed: {e:?}")),
        32 => Aes256CbcDec::new(key.into(), iv.into())
            .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
            .map_err(|e| anyhow!("AES-256-CBC decrypt failed: {e:?}")),
        n => bail!("unsupported AES-CBC key length: {n} (expected 16 or 32)"),
    }
}

/// Zalo `ParamsEncryptor` (recovered class `C` in module `fBUP`).
/// Used for `reqqr`, `getCaptcha`, `loginByPasswv2`, `getLoginInfo`, `loginEmailPassword`.
#[derive(Debug, Clone)]
pub struct ParamsEncryptor {
    pub zcid: String,
    pub zcid_ext: String,
    pub enc_ver: String,
    pub encrypt_key: String,
}

impl ParamsEncryptor {
    pub fn new(api_type: i32, imei: &str, first_launch_time_ms: i64) -> Result<Self> {
        let zcid_ext = random_hex_string(6, 12);
        Self::with_ext(api_type, imei, first_launch_time_ms, &zcid_ext)
    }

    pub fn with_ext(
        api_type: i32,
        imei: &str,
        first_launch_time_ms: i64,
        zcid_ext: &str,
    ) -> Result<Self> {
        let raw_zcid = format!("{api_type},{imei},{first_launch_time_ms}");
        let zcid_bytes = aes_cbc_encrypt_bytes(
            zsecure_keys::PARAM_CIPHER_KEY.as_bytes(),
            &ZERO_IV,
            raw_zcid.as_bytes(),
        )?;
        let zcid = hex::encode_upper(zcid_bytes);

        let md5_ext = md5_hex(zcid_ext.as_bytes()).to_uppercase();
        let (even_md5, _) = split_even_odd(&md5_ext);
        let (even_zcid, mut odd_zcid) = split_even_odd(&zcid);
        odd_zcid.reverse();

        if even_md5.len() < 8 || even_zcid.len() < 12 || odd_zcid.len() < 12 {
            bail!("ParamCipher key derivation produced short segments");
        }

        let mut encrypt_key = String::with_capacity(32);
        for c in &even_md5[..8] {
            encrypt_key.push(*c);
        }
        for c in &even_zcid[..12] {
            encrypt_key.push(*c);
        }
        for c in &odd_zcid[..12] {
            encrypt_key.push(*c);
        }

        Ok(Self {
            zcid,
            zcid_ext: zcid_ext.to_string(),
            enc_ver: "v2".to_string(),
            encrypt_key,
        })
    }

    /// Encrypt JSON payload into base64 ciphertext using `encrypt_key` (AES-256-CBC, zero IV).
    pub fn encrypt_json(&self, json_str: &str) -> Result<String> {
        let ct = aes_cbc_encrypt_bytes(self.encrypt_key.as_bytes(), &ZERO_IV, json_str.as_bytes())?;
        Ok(B64.encode(ct))
    }

    /// Decrypt server response `data` field (URL-decoded Base64 -> UTF-8 JSON).
    pub fn decrypt_response(&self, encrypted_b64: &str) -> Result<String> {
        let decoded_uri = urlencoding::decode(encrypted_b64)
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| encrypted_b64.to_string());
        let raw = B64
            .decode(decoded_uri.trim())
            .context("base64 decode response")?;
        let pt = aes_cbc_decrypt_bytes(self.encrypt_key.as_bytes(), &ZERO_IV, &raw)?;
        String::from_utf8(pt).context("decrypted response is not valid UTF-8")
    }

    /// Build the full signed query/form parameter map (`zcid`, `zcid_ext`, `enc_ver`, `params`, `type`, `client_version`, `signkey`).
    pub fn build_signed_params(
        &self,
        action: &str,
        payload_json: &str,
        api_type: i32,
        client_version: i32,
    ) -> Result<BTreeMap<String, String>> {
        let encrypted_data = self.encrypt_json(payload_json)?;
        let mut map = BTreeMap::new();
        map.insert("zcid".to_string(), self.zcid.clone());
        map.insert("zcid_ext".to_string(), self.zcid_ext.clone());
        map.insert("enc_ver".to_string(), self.enc_ver.clone());
        map.insert("params".to_string(), encrypted_data);
        map.insert("type".to_string(), api_type.to_string());
        map.insert("client_version".to_string(), client_version.to_string());
        let sk = sign_key(action, &map);
        map.insert("signkey".to_string(), sk);
        Ok(map)
    }
}

/// Zalo `PasswordCipher` (recovered class `y` in module `fBUP`).
#[derive(Debug, Clone)]
pub struct PasswordCipher {
    pub salt: String,
    pub enk: String,
}

impl PasswordCipher {
    pub fn new(phone: &str, imei: &str) -> Result<Self> {
        let salt = random_hex_string(8, 8);
        Self::with_salt(phone, imei, &salt)
    }

    pub fn with_salt(phone: &str, imei: &str, salt: &str) -> Result<Self> {
        let seed = format!("{}-{}-{}-{}", zsecure_keys::PASSWORD_CIPHER_KEY, phone, imei, salt);
        let digest = sha256_hex(seed.as_bytes()).to_uppercase();
        let (even, mut odd) = split_even_odd(&digest);
        odd.reverse();
        if even.len() < 16 || odd.len() < 16 {
            bail!("PasswordCipher key derivation failed");
        }
        let mut enk = String::with_capacity(32);
        for c in &even[..16] {
            enk.push(*c);
        }
        for c in &odd[..16] {
            enk.push(*c);
        }
        Ok(Self {
            salt: salt.to_string(),
            enk,
        })
    }

    pub fn encrypt_password(&self, password: &str) -> Result<String> {
        let rev: String = password.chars().rev().collect();
        let combined = format!("{}{}", self.salt, rev);
        let ct = aes_cbc_encrypt_bytes(self.enk.as_bytes(), &ZERO_IV, combined.as_bytes())?;
        Ok(B64.encode(ct))
    }
}

/// Authenticated Zalo API parameter cipher using Base64-encoded `zpw_sek` session key.
#[derive(Debug, Clone)]
pub struct ZpwSekCipher {
    key_bytes: Vec<u8>,
}

impl ZpwSekCipher {
    pub fn from_base64(zpw_sek: &str) -> Result<Self> {
        let key_bytes = B64
            .decode(zpw_sek.trim())
            .context("invalid base64 zpw_sek")?;
        if key_bytes.len() != 16 && key_bytes.len() != 32 {
            bail!(
                "unexpected zpw_sek key size: {} bytes (expected 16 or 32)",
                key_bytes.len()
            );
        }
        Ok(Self { key_bytes })
    }

    pub fn encode_aes(&self, plaintext: &str) -> Result<String> {
        let ct = aes_cbc_encrypt_bytes(&self.key_bytes, &ZERO_IV, plaintext.as_bytes())?;
        Ok(B64.encode(ct))
    }

    pub fn decode_aes(&self, ciphertext_b64: &str) -> Result<String> {
        let decoded_uri = urlencoding::decode(ciphertext_b64)
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| ciphertext_b64.to_string());
        let raw = B64
            .decode(decoded_uri.trim())
            .context("base64 decode zpw_enk payload")?;
        let pt = aes_cbc_decrypt_bytes(&self.key_bytes, &ZERO_IV, &raw)?;
        String::from_utf8(pt).context("zpw_enk decrypted bytes not UTF-8")
    }
}

/// Decrypt & decompress inbound WebSocket frame payload per `WebsocketManager._decrypt` & `_decompress`.
///
/// Formats:
/// - `encrypt == 0`: plaintext JSON (pass through)
/// - `encrypt == 1`: Base64 -> zlib inflate -> UTF-8
/// - `encrypt == 2`: URL-decode -> Base64 -> `[16B IV][16B AAD][ciphertext+16B tag]` -> AES-GCM decrypt -> zlib inflate -> UTF-8
/// - `encrypt == 3`: URL-decode -> Base64 -> `[16B IV][16B AAD][ciphertext+16B tag]` -> AES-GCM decrypt -> UTF-8
pub fn decrypt_socket_payload(
    encrypted_data: &str,
    encrypt_mode: i32,
    cipher_key_b64: Option<&str>,
) -> Result<String> {
    match encrypt_mode {
        encrypt_type::NONE => Ok(encrypted_data.to_string()),
        encrypt_type::COMPRESSED_BASE64 => {
            let raw = B64
                .decode(encrypted_data.trim())
                .context("ws base64 decode (mode 1)")?;
            let inflated = zlib_inflate(&raw)?;
            String::from_utf8(inflated).context("ws inflated utf8")
        }
        encrypt_type::AES_GCM_ZLIB | encrypt_type::AES_GCM_RAW => {
            let key_b64 = cipher_key_b64
                .ok_or_else(|| anyhow!("missing WebSocket cipherKey for encrypt mode {encrypt_mode}"))?;
            let key = B64.decode(key_b64.trim()).context("decode ws cipherKey")?;
            let url_decoded = urlencoding::decode(encrypted_data)
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| encrypted_data.to_string());
            let raw = B64.decode(url_decoded.trim()).context("decode ws payload b64")?;
            if raw.len() < 48 {
                bail!("ws encrypted payload too short: {} bytes (need >= 48)", raw.len());
            }
            let iv = &raw[0..16];
            let aad = &raw[16..32];
            let ct = &raw[32..];
            let plaintext = aes_gcm_16iv_decrypt(&key, iv, aad, ct)?;
            if encrypt_mode == encrypt_type::AES_GCM_RAW {
                String::from_utf8(plaintext).context("ws mode 3 utf8")
            } else {
                let inflated = zlib_inflate(&plaintext)?;
                String::from_utf8(inflated).context("ws mode 2 inflated utf8")
            }
        }
        other => bail!("unsupported WebSocket encrypt type: {other}"),
    }
}

/// Encrypt & compress a WebSocket payload (used by loopback test server & verification tests).
pub fn encrypt_socket_payload(
    plaintext: &str,
    encrypt_mode: i32,
    cipher_key_b64: Option<&str>,
) -> Result<String> {
    match encrypt_mode {
        encrypt_type::NONE => Ok(plaintext.to_string()),
        encrypt_type::COMPRESSED_BASE64 => {
            let deflated = zlib_deflate(plaintext.as_bytes())?;
            Ok(B64.encode(deflated))
        }
        encrypt_type::AES_GCM_ZLIB | encrypt_type::AES_GCM_RAW => {
            let key_b64 = cipher_key_b64
                .ok_or_else(|| anyhow!("missing cipherKey for encrypt mode {encrypt_mode}"))?;
            let key = B64.decode(key_b64.trim()).context("decode cipherKey")?;
            let body = if encrypt_mode == encrypt_type::AES_GCM_ZLIB {
                zlib_deflate(plaintext.as_bytes())?
            } else {
                plaintext.as_bytes().to_vec()
            };
            let mut rng = rand::thread_rng();
            let mut iv = [0u8; 16];
            let mut aad = [0u8; 16];
            rng.fill(&mut iv);
            rng.fill(&mut aad);
            let ct = aes_gcm_16iv_encrypt(&key, &iv, &aad, &body)?;
            let mut combined = Vec::with_capacity(32 + ct.len());
            combined.extend_from_slice(&iv);
            combined.extend_from_slice(&aad);
            combined.extend_from_slice(&ct);
            Ok(B64.encode(combined))
        }
        other => bail!("unsupported encrypt mode: {other}"),
    }
}

fn aes_gcm_16iv_decrypt(key: &[u8], iv: &[u8], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    let nonce = GenericArray::<u8, U16>::from_slice(iv);
    let payload = Payload { msg: ct, aad };
    match key.len() {
        16 => {
            let cipher = Aes128Gcm16::new_from_slice(key)
                .map_err(|e| anyhow!("AES-128-GCM init: {e}"))?;
            cipher
                .decrypt(nonce, payload)
                .map_err(|e| anyhow!("AES-128-GCM decrypt failed: {e}"))
        }
        32 => {
            let cipher = Aes256Gcm16::new_from_slice(key)
                .map_err(|e| anyhow!("AES-256-GCM init: {e}"))?;
            cipher
                .decrypt(nonce, payload)
                .map_err(|e| anyhow!("AES-256-GCM decrypt failed: {e}"))
        }
        n => bail!("unsupported AES-GCM key size: {n}"),
    }
}

fn aes_gcm_16iv_encrypt(key: &[u8], iv: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    let nonce = GenericArray::<u8, U16>::from_slice(iv);
    let payload = Payload { msg: pt, aad };
    match key.len() {
        16 => {
            let cipher = Aes128Gcm16::new_from_slice(key)
                .map_err(|e| anyhow!("AES-128-GCM init: {e}"))?;
            cipher
                .encrypt(nonce, payload)
                .map_err(|e| anyhow!("AES-128-GCM encrypt failed: {e}"))
        }
        32 => {
            let cipher = Aes256Gcm16::new_from_slice(key)
                .map_err(|e| anyhow!("AES-256-GCM init: {e}"))?;
            cipher
                .encrypt(nonce, payload)
                .map_err(|e| anyhow!("AES-256-GCM encrypt failed: {e}"))
        }
        n => bail!("unsupported AES-GCM key size: {n}"),
    }
}

pub fn zlib_inflate(data: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = ZlibDecoder::new(data);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .context("zlib inflate failed")?;
    Ok(out)
}

pub fn zlib_deflate(data: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(data)?;
    encoder.finish().context("zlib deflate failed")
}

/// Local database & secret storage cipher (matching Zalo `AESCBCEncryption v1` & `zsafeStorageKey`).
/// Prefixes encrypted values with `"v1:"` + hex(IV) + ":" + base64(ciphertext) so legacy plaintext reads seamlessly.
#[derive(Debug, Clone)]
pub struct LocalFieldCipher {
    key: [u8; 32],
}

impl LocalFieldCipher {
    pub fn from_secret(secret: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(zsecure_keys::ZSAFE_STORAGE_KEY.as_bytes());
        hasher.update(b":");
        hasher.update(secret.as_bytes());
        let digest = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest);
        Self { key }
    }

    pub fn encrypt_field(&self, plaintext: &str) -> Result<String> {
        let mut iv = [0u8; 16];
        rand::thread_rng().fill(&mut iv);
        let ct = aes_cbc_encrypt_bytes(&self.key, &iv, plaintext.as_bytes())?;
        Ok(format!("v1:{}:{}", hex::encode(iv), B64.encode(ct)))
    }

    pub fn decrypt_field(&self, stored: &str) -> Result<String> {
        if let Some(rest) = stored.strip_prefix("v1:") {
            let (iv_hex, ct_b64) = rest
                .split_once(':')
                .ok_or_else(|| anyhow!("malformed v1 encrypted field"))?;
            let iv_vec = hex::decode(iv_hex).context("decode field IV")?;
            if iv_vec.len() != 16 {
                bail!("invalid field IV length");
            }
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&iv_vec);
            let ct = B64.decode(ct_b64).context("decode field ciphertext")?;
            let pt = aes_cbc_decrypt_bytes(&self.key, &iv, &ct)?;
            String::from_utf8(pt).context("decrypted field utf8")
        } else {
            // Backward-compatible plaintext / v0 passthrough
            Ok(stored.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sign_key_deterministic() {
        let mut p = BTreeMap::new();
        p.insert("imei".into(), "test-imei".into());
        p.insert("type".into(), "30".into());
        p.insert("client_version".into(), "697".into());
        let sk = sign_key("getserverinfo", &p);
        assert_eq!(sk.len(), 32);
        // Verified concatenation: "zsecuregetserverinfo697test-imei30"
        assert_eq!(sk, md5_hex(b"zsecuregetserverinfo697test-imei30"));
    }

    #[test]
    fn test_params_encryptor_roundtrip() {
        let enc = ParamsEncryptor::with_ext(30, "test-imei-linux", 1700000000000, "a1b2c3d4").unwrap();
        assert_eq!(enc.encrypt_key.len(), 32);
        let msg = r#"{"language":"vi","imei":"test-imei-linux"}"#;
        let ct = enc.encrypt_json(msg).unwrap();
        let pt = enc.decrypt_response(&ct).unwrap();
        assert_eq!(pt, msg);
    }

    #[test]
    fn test_password_cipher() {
        let pc = PasswordCipher::with_salt("0912345678", "test-imei", "12345678").unwrap();
        assert_eq!(pc.enk.len(), 32);
        let enc_pw = pc.encrypt_password("MySecret123").unwrap();
        assert!(!enc_pw.is_empty());
        // Decrypt directly to verify salt + reversed password
        let raw = B64.decode(&enc_pw).unwrap();
        let pt = String::from_utf8(aes_cbc_decrypt_bytes(pc.enk.as_bytes(), &ZERO_IV, &raw).unwrap()).unwrap();
        assert_eq!(pt, "12345678321terceSyM");
    }

    #[test]
    fn test_zpw_sek_roundtrip() {
        let key_b64 = B64.encode(b"0123456789abcdef"); // 16-byte AES-128 key
        let cipher = ZpwSekCipher::from_base64(&key_b64).unwrap();
        let orig = r#"{"message":"Xin chào Zalo Rust!"}"#;
        let ct = cipher.encode_aes(orig).unwrap();
        assert_eq!(cipher.decode_aes(&ct).unwrap(), orig);
    }

    #[test]
    fn test_socket_decrypt_all_modes() {
        let key_b64 = B64.encode([0x42u8; 32]);
        let sample = r#"{"msgs":[{"content":"Tiếng Việt có dấu ❤️"}]}"#;
        for mode in [0, 1, 2, 3] {
            let wire = encrypt_socket_payload(sample, mode, Some(&key_b64)).unwrap();
            let decoded = decrypt_socket_payload(&wire, mode, Some(&key_b64)).unwrap();
            assert_eq!(decoded, sample, "failed for mode {mode}");
        }
    }

    #[test]
    fn test_local_field_cipher() {
        let c = LocalFieldCipher::from_secret("user-12345");
        let enc = c.encrypt_field("Tin nhắn bí mật").unwrap();
        assert!(enc.starts_with("v1:"));
        assert_eq!(c.decrypt_field(&enc).unwrap(), "Tin nhắn bí mật");
        assert_eq!(c.decrypt_field("legacy-plaintext").unwrap(), "legacy-plaintext");
    }
}
