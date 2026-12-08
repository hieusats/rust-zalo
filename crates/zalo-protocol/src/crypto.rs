//! Exact Zalo PC 26.11.12 wire & local storage cryptography:
//! - `ParamsEncryptor` (zcid, zcid_ext, enc_ver=v2, AES-256-CBC zero-IV PKCS7)
//! - `PasswordCipher` (SHA-256 salted key derivation + reversed password AES-256-CBC)
//! - `ZpwSekCipher` (Base64 zpw_sek AES-128/192/256-CBC zero-IV PKCS7 for authenticated calls)
//! - `sign_key` (`md5("zsecure" + action + sorted_param_values)`)
//! - `decrypt_socket_payload` (encrypt 0/1/2/3 with AES-GCM 16-byte IV + 16-byte AAD + auto zlib/gzip inflate)
//! - `ZaloDbBasicCipher` (Zalo PC v0 `BasicEncryption` repeating UTF-16 XOR from `9jfX`)
//! - `ZaloDbAesV1WebCrypto` (Zalo PC v1 `AESCBCEncryption` PBKDF2-HMAC-SHA256 1000-iter AES-256-CBC from `9jfX`)
//! - `ZaloDbAesV1SyncCompat` (Zalo PC v1 CryptoJS sync PBKDF2-HMAC-SHA1 128B + 38-round Rijndael-CBC from `9jfX`/`NFKh`)
//! - `ZaloSecureLocalStorageCipher` (`z_ecrp_` + repeating UTF-16 XOR from `igA5`)
//! - `LocalFieldCipher` (local SQLite `v1:<iv>:<ct>` sensitive column encryption)

use aes::cipher::consts::U16;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes::{Aes128, Aes192, Aes256};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::AesGcm;
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use flate2::read::{GzDecoder, ZlibDecoder};
use flate2::write::{GzEncoder, ZlibEncoder};
use flate2::Compression;
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use rand::Rng;
use sha1::Sha1;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::io::{Read, Write};

use crate::constants::{encrypt_type, zsecure_keys};

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Aes192CbcEnc = cbc::Encryptor<Aes192>;
type Aes192CbcDec = cbc::Decryptor<Aes192>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type Aes128Gcm16 = AesGcm<Aes128, U16>;
type Aes256Gcm16 = AesGcm<Aes256, U16>;
type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

const ZERO_IV: [u8; 16] = [0u8; 16];

/// Fixed 16-byte salt & IV constant `P` from Zalo PC `9jfX` (`utility-process-sqlite.js`).
pub const ZALO_DB_FIXED_SALT_IV: [u8; 16] = [
    221, 179, 255, 0, 79, 11, 0, 70, 61, 94, 221, 189, 11, 233, 96, 177,
];

/// Prefix used by Zalo PC `igA5` `SecureLocalStorage` encrypted entries.
pub const ZALO_SECURE_LS_PREFIX: &str = "z_ecrp_";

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

/// Raw AES-128/192/256-CBC encrypt with PKCS7 padding.
pub fn aes_cbc_encrypt_bytes(key: &[u8], iv: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>> {
    match key.len() {
        16 => Ok(Aes128CbcEnc::new(key.into(), iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext)),
        24 => Ok(Aes192CbcEnc::new(key.into(), iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext)),
        32 => Ok(Aes256CbcEnc::new(key.into(), iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext)),
        n => bail!("unsupported AES-CBC key length: {n} (expected 16, 24, or 32)"),
    }
}

/// Raw AES-128/192/256-CBC decrypt with PKCS7 padding.
pub fn aes_cbc_decrypt_bytes(key: &[u8], iv: &[u8; 16], ciphertext: &[u8]) -> Result<Vec<u8>> {
    match key.len() {
        16 => Aes128CbcDec::new(key.into(), iv.into())
            .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
            .map_err(|e| anyhow!("AES-128-CBC decrypt failed: {e:?}")),
        24 => Aes192CbcDec::new(key.into(), iv.into())
            .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
            .map_err(|e| anyhow!("AES-192-CBC decrypt failed: {e:?}")),
        32 => Aes256CbcDec::new(key.into(), iv.into())
            .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
            .map_err(|e| anyhow!("AES-256-CBC decrypt failed: {e:?}")),
        n => bail!("unsupported AES-CBC key length: {n} (expected 16, 24, or 32)"),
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
        if key_bytes.len() != 16 && key_bytes.len() != 24 && key_bytes.len() != 32 {
            bail!(
                "unexpected zpw_sek key size: {} bytes (expected 16, 24, or 32)",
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

/// Encrypt & compress a WebSocket payload using gzip (for testing `pako.inflate` gzip auto-detection).
pub fn encrypt_socket_payload_gzip(
    plaintext: &str,
    encrypt_mode: i32,
    cipher_key_b64: Option<&str>,
) -> Result<String> {
    match encrypt_mode {
        encrypt_type::NONE => Ok(plaintext.to_string()),
        encrypt_type::COMPRESSED_BASE64 => {
            let deflated = gzip_deflate(plaintext.as_bytes())?;
            Ok(B64.encode(deflated))
        }
        encrypt_type::AES_GCM_ZLIB | encrypt_type::AES_GCM_RAW => {
            let key_b64 = cipher_key_b64
                .ok_or_else(|| anyhow!("missing cipherKey for encrypt mode {encrypt_mode}"))?;
            let key = B64.decode(key_b64.trim()).context("decode cipherKey")?;
            let body = if encrypt_mode == encrypt_type::AES_GCM_ZLIB {
                gzip_deflate(plaintext.as_bytes())?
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

/// Auto-detect gzip (`0x1f 0x8b`) vs zlib stream and inflate, matching `pako.inflate` (`windowBits = 47`).
pub fn auto_inflate(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b {
        let mut decoder = GzDecoder::new(data);
        decoder
            .read_to_end(&mut out)
            .context("gzip inflate failed")?;
    } else {
        let mut decoder = ZlibDecoder::new(data);
        decoder
            .read_to_end(&mut out)
            .context("zlib inflate failed")?;
    }
    Ok(out)
}

pub fn zlib_inflate(data: &[u8]) -> Result<Vec<u8>> {
    auto_inflate(data)
}

pub fn zlib_deflate(data: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(data)?;
    encoder.finish().context("zlib deflate failed")
}

pub fn gzip_deflate(data: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(data)?;
    encoder.finish().context("gzip deflate failed")
}

/// RFC 2898 PBKDF2-HMAC-SHA256.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(dk_len + 32);
    let blocks = (dk_len + 31) / 32;
    for block_idx in 1..=(blocks as u32) {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC accepts any key size");
        mac.update(salt);
        mac.update(&block_idx.to_be_bytes());
        let mut u: [u8; 32] = mac.finalize().into_bytes().into();
        let mut t = u;
        for _ in 1..iterations {
            let mut m = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC accepts any key size");
            m.update(&u);
            u = m.finalize().into_bytes().into();
            for (tb, ub) in t.iter_mut().zip(u.iter()) {
                *tb ^= *ub;
            }
        }
        out.extend_from_slice(&t);
    }
    out.truncate(dk_len);
    out
}

/// RFC 2898 PBKDF2-HMAC-SHA1.
pub fn pbkdf2_hmac_sha1(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(dk_len + 20);
    let blocks = (dk_len + 19) / 20;
    for block_idx in 1..=(blocks as u32) {
        let mut mac = <HmacSha1 as Mac>::new_from_slice(password).expect("HMAC accepts any key size");
        mac.update(salt);
        mac.update(&block_idx.to_be_bytes());
        let mut u: [u8; 20] = mac.finalize().into_bytes().into();
        let mut t = u;
        for _ in 1..iterations {
            let mut m = <HmacSha1 as Mac>::new_from_slice(password).expect("HMAC accepts any key size");
            m.update(&u);
            u = m.finalize().into_bytes().into();
            for (tb, ub) in t.iter_mut().zip(u.iter()) {
                *tb ^= *ub;
            }
        }
        out.extend_from_slice(&t);
    }
    out.truncate(dk_len);
    out
}

/// Zalo PC v0 DB `BasicEncryption` (module `9jfX`, class `N`): repeating-key UTF-16 code-unit XOR.
#[derive(Debug, Clone)]
pub struct ZaloDbBasicCipher {
    key_utf16: Vec<u16>,
}

impl ZaloDbBasicCipher {
    pub fn new(key: &str) -> Result<Self> {
        let key_utf16: Vec<u16> = key.encode_utf16().collect();
        if key_utf16.is_empty() {
            bail!("ZaloDbBasicCipher key must not be empty");
        }
        Ok(Self { key_utf16 })
    }

    pub fn xor_utf16_units(input: &[u16], key: &[u16]) -> Result<Vec<u16>> {
        if key.is_empty() {
            bail!("XOR key must not be empty");
        }
        let mut out = Vec::with_capacity(input.len());
        let mut k = 0usize;
        for &u in input {
            out.push(u ^ key[k]);
            k += 1;
            if k >= key.len() {
                k = 0;
            }
        }
        Ok(out)
    }

    pub fn encrypt_str(&self, plaintext: &str) -> Result<String> {
        let units: Vec<u16> = plaintext.encode_utf16().collect();
        let xored = Self::xor_utf16_units(&units, &self.key_utf16)?;
        String::from_utf16(&xored).context("XOR result contains invalid UTF-16 surrogate")
    }

    pub fn decrypt_str(&self, ciphertext: &str) -> Result<String> {
        self.encrypt_str(ciphertext)
    }

    pub fn encrypt_value(&self, value: &serde_json::Value) -> Result<String> {
        let json = serde_json::to_string(value).context("serialize JSON for ZaloDbBasicCipher")?;
        self.encrypt_str(&json)
    }

    pub fn decrypt_value(&self, ciphertext: &str) -> Result<serde_json::Value> {
        let json = self.decrypt_str(ciphertext)?;
        serde_json::from_str(&json).context("parse decrypted ZaloDbBasicCipher JSON")
    }
}

/// Zalo PC v1 DB `AESCBCEncryption` (WebCrypto async path in `9jfX`):
/// PBKDF2-HMAC-SHA256 (`1000` iters, 32-byte key, fixed salt/IV `ZALO_DB_FIXED_SALT_IV`),
/// AES-256-CBC PKCS7, raw Base64 output (no `"v1:"` prefix).
#[derive(Debug, Clone)]
pub struct ZaloDbAesV1WebCrypto {
    key: [u8; 32],
}

impl ZaloDbAesV1WebCrypto {
    pub fn new(secret_key: &str) -> Self {
        let dk = pbkdf2_hmac_sha256(secret_key.as_bytes(), &ZALO_DB_FIXED_SALT_IV, 1000, 32);
        let mut key = [0u8; 32];
        key.copy_from_slice(&dk);
        Self { key }
    }

    pub fn derived_key(&self) -> &[u8; 32] {
        &self.key
    }

    pub fn encrypt_str(&self, plaintext: &str) -> Result<String> {
        let ct = aes_cbc_encrypt_bytes(&self.key, &ZALO_DB_FIXED_SALT_IV, plaintext.as_bytes())?;
        Ok(B64.encode(ct))
    }

    pub fn decrypt_str(&self, ciphertext_b64: &str) -> Result<String> {
        let raw = B64
            .decode(ciphertext_b64.trim())
            .context("base64 decode ZaloDbAesV1WebCrypto ciphertext")?;
        let pt = aes_cbc_decrypt_bytes(&self.key, &ZALO_DB_FIXED_SALT_IV, &raw)?;
        String::from_utf8(pt).context("decrypted ZaloDbAesV1WebCrypto bytes not UTF-8")
    }

    pub fn encrypt_value(&self, value: &serde_json::Value) -> Result<String> {
        let json = serde_json::to_string(value)?;
        self.encrypt_str(&json)
    }

    pub fn decrypt_value(&self, ciphertext_b64: &str) -> Result<serde_json::Value> {
        let json = self.decrypt_str(ciphertext_b64)?;
        serde_json::from_str(&json).context("parse decrypted ZaloDbAesV1WebCrypto JSON")
    }
}

/// Zalo PC v1 DB `AESCBCEncryption` CryptoJS sync compatibility codec (`9jfX` `secureSync`/`revealSync` + `NFKh`):
/// - `WordArray.create(P)` expands the 16-element JS array `P` into 16 32-bit big-endian words (64 bytes).
/// - `CryptoJS.PBKDF2(key, WordArray(P), { keySize: 32, hasher: SHA1, iterations: 1 })` derives a 128-byte (32-word) key.
/// - CryptoJS AES-CBC runs `nRounds = keySize + 6 = 38` Rijndael rounds with IV = first 4 words of `WordArray(P)`
///   (`000000dd000000b3000000ff00000000`) and PKCS7 padding, returning Base64 ciphertext.
#[derive(Debug, Clone)]
pub struct ZaloDbAesV1SyncCompat {
    derived_key: [u8; 128],
    round_keys: [u32; 156],
}

mod cryptojs_rijndael38 {
    pub const N_KEY_WORDS: usize = 32;
    pub const N_ROUNDS: usize = N_KEY_WORDS + 6;
    pub const SCHEDULE_WORDS: usize = 4 * (N_ROUNDS + 1);

    const SBOX: [u8; 256] = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
    ];

    const INV_SBOX: [u8; 256] = [
        0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
        0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
        0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
        0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
        0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
        0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
        0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
        0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
        0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
        0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
        0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
        0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
        0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
        0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
        0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
        0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
    ];

    const RCON: [u8; 11] = [0, 1, 2, 4, 8, 16, 32, 64, 128, 27, 54];

    #[inline]
    fn sub_word(w: u32) -> u32 {
        ((SBOX[(w >> 24) as usize] as u32) << 24)
            | ((SBOX[((w >> 16) & 0xff) as usize] as u32) << 16)
            | ((SBOX[((w >> 8) & 0xff) as usize] as u32) << 8)
            | (SBOX[(w & 0xff) as usize] as u32)
    }

    pub fn expand_key_128b(key: &[u8; 128]) -> [u32; SCHEDULE_WORDS] {
        let mut w = [0u32; SCHEDULE_WORDS];
        for s in 0..SCHEDULE_WORDS {
            if s < N_KEY_WORDS {
                w[s] = u32::from_be_bytes([
                    key[4 * s],
                    key[4 * s + 1],
                    key[4 * s + 2],
                    key[4 * s + 3],
                ]);
            } else {
                let mut t = w[s - 1];
                if s % N_KEY_WORDS == 0 {
                    t = sub_word(t.rotate_left(8)) ^ ((RCON[s / N_KEY_WORDS] as u32) << 24);
                } else if s % N_KEY_WORDS == 4 {
                    t = sub_word(t);
                }
                w[s] = w[s - N_KEY_WORDS] ^ t;
            }
        }
        w
    }

    #[inline]
    fn xtime(x: u8) -> u8 {
        (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0 }
    }

    #[inline]
    fn gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0u8;
        for _ in 0..8 {
            if (b & 1) != 0 {
                p ^= a;
            }
            a = xtime(a);
            b >>= 1;
        }
        p
    }

    #[inline]
    fn add_round_key(state: &mut [u8; 16], rk: &[u32]) {
        for c in 0..4 {
            let kb = rk[c].to_be_bytes();
            state[4 * c] ^= kb[0];
            state[4 * c + 1] ^= kb[1];
            state[4 * c + 2] ^= kb[2];
            state[4 * c + 3] ^= kb[3];
        }
    }

    #[inline]
    fn shift_rows(s: &mut [u8; 16]) {
        let t = *s;
        s[1] = t[5];
        s[5] = t[9];
        s[9] = t[13];
        s[13] = t[1];
        s[2] = t[10];
        s[6] = t[14];
        s[10] = t[2];
        s[14] = t[6];
        s[3] = t[15];
        s[7] = t[3];
        s[11] = t[7];
        s[15] = t[11];
    }

    #[inline]
    fn inv_shift_rows(s: &mut [u8; 16]) {
        let t = *s;
        s[1] = t[13];
        s[5] = t[1];
        s[9] = t[5];
        s[13] = t[9];
        s[2] = t[10];
        s[6] = t[14];
        s[10] = t[2];
        s[14] = t[6];
        s[3] = t[7];
        s[7] = t[11];
        s[11] = t[15];
        s[15] = t[3];
    }

    #[inline]
    fn mix_columns(s: &mut [u8; 16]) {
        for c in 0..4 {
            let i = 4 * c;
            let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
            let t = a0 ^ a1 ^ a2 ^ a3;
            s[i] = a0 ^ t ^ xtime(a0 ^ a1);
            s[i + 1] = a1 ^ t ^ xtime(a1 ^ a2);
            s[i + 2] = a2 ^ t ^ xtime(a2 ^ a3);
            s[i + 3] = a3 ^ t ^ xtime(a3 ^ a0);
        }
    }

    #[inline]
    fn inv_mix_columns(s: &mut [u8; 16]) {
        for c in 0..4 {
            let i = 4 * c;
            let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
            s[i] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
            s[i + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
            s[i + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
            s[i + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14);
        }
    }

    pub fn encrypt_block(block: &mut [u8; 16], rk: &[u32; SCHEDULE_WORDS]) {
        add_round_key(block, &rk[0..4]);
        for round in 1..N_ROUNDS {
            for b in block.iter_mut() {
                *b = SBOX[*b as usize];
            }
            shift_rows(block);
            mix_columns(block);
            add_round_key(block, &rk[4 * round..4 * round + 4]);
        }
        for b in block.iter_mut() {
            *b = SBOX[*b as usize];
        }
        shift_rows(block);
        add_round_key(block, &rk[4 * N_ROUNDS..4 * N_ROUNDS + 4]);
    }

    pub fn decrypt_block(block: &mut [u8; 16], rk: &[u32; SCHEDULE_WORDS]) {
        add_round_key(block, &rk[4 * N_ROUNDS..4 * N_ROUNDS + 4]);
        for round in (1..N_ROUNDS).rev() {
            inv_shift_rows(block);
            for b in block.iter_mut() {
                *b = INV_SBOX[*b as usize];
            }
            add_round_key(block, &rk[4 * round..4 * round + 4]);
            inv_mix_columns(block);
        }
        inv_shift_rows(block);
        for b in block.iter_mut() {
            *b = INV_SBOX[*b as usize];
        }
        add_round_key(block, &rk[0..4]);
    }
}

impl ZaloDbAesV1SyncCompat {
    /// 64-byte salt corresponding to `CryptoJS.lib.WordArray.create(P)`.
    pub fn word_array_salt() -> [u8; 64] {
        let mut salt = [0u8; 64];
        for (i, &b) in ZALO_DB_FIXED_SALT_IV.iter().enumerate() {
            salt[4 * i + 3] = b;
        }
        salt
    }

    /// 16-byte IV corresponding to the first 4 words of `CryptoJS.lib.WordArray.create(P)`
    /// (`000000dd000000b3000000ff00000000`).
    pub fn cbc_iv() -> [u8; 16] {
        let salt = Self::word_array_salt();
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&salt[0..16]);
        iv
    }

    pub fn new(secret_key: &str) -> Self {
        let salt = Self::word_array_salt();
        let dk = pbkdf2_hmac_sha1(secret_key.as_bytes(), &salt, 1, 128);
        let mut derived_key = [0u8; 128];
        derived_key.copy_from_slice(&dk);
        let round_keys = cryptojs_rijndael38::expand_key_128b(&derived_key);
        Self {
            derived_key,
            round_keys,
        }
    }

    pub fn derived_key_bytes(&self) -> &[u8; 128] {
        &self.derived_key
    }

    pub fn encrypt_str(&self, plaintext: &str) -> Result<String> {
        let input = plaintext.as_bytes();
        let pad_len = 16 - (input.len() % 16);
        let mut buf = Vec::with_capacity(input.len() + pad_len);
        buf.extend_from_slice(input);
        buf.resize(input.len() + pad_len, pad_len as u8);

        let mut prev = Self::cbc_iv();
        for chunk in buf.chunks_exact_mut(16) {
            let mut block = [0u8; 16];
            for i in 0..16 {
                block[i] = chunk[i] ^ prev[i];
            }
            cryptojs_rijndael38::encrypt_block(&mut block, &self.round_keys);
            chunk.copy_from_slice(&block);
            prev = block;
        }
        Ok(B64.encode(&buf))
    }

    pub fn decrypt_str(&self, ciphertext_b64: &str) -> Result<String> {
        let raw = B64
            .decode(ciphertext_b64.trim())
            .context("base64 decode ZaloDbAesV1SyncCompat ciphertext")?;
        if raw.is_empty() || raw.len() % 16 != 0 {
            bail!(
                "invalid ZaloDbAesV1SyncCompat ciphertext length: {}",
                raw.len()
            );
        }
        let mut prev = Self::cbc_iv();
        let mut out = Vec::with_capacity(raw.len());
        for chunk in raw.chunks_exact(16) {
            let mut ct_block = [0u8; 16];
            ct_block.copy_from_slice(chunk);
            let mut pt_block = ct_block;
            cryptojs_rijndael38::decrypt_block(&mut pt_block, &self.round_keys);
            for i in 0..16 {
                pt_block[i] ^= prev[i];
            }
            out.extend_from_slice(&pt_block);
            prev = ct_block;
        }
        let pad = *out.last().unwrap_or(&0) as usize;
        if pad == 0 || pad > 16 || pad > out.len() {
            bail!("invalid PKCS7 padding in ZaloDbAesV1SyncCompat");
        }
        if !out[out.len() - pad..].iter().all(|&b| b as usize == pad) {
            bail!("corrupt PKCS7 padding bytes in ZaloDbAesV1SyncCompat");
        }
        out.truncate(out.len() - pad);
        String::from_utf8(out).context("decrypted ZaloDbAesV1SyncCompat bytes not UTF-8")
    }

    pub fn encrypt_value(&self, value: &serde_json::Value) -> Result<String> {
        let json = serde_json::to_string(value)?;
        self.encrypt_str(&json)
    }

    pub fn decrypt_value(&self, ciphertext_b64: &str) -> Result<serde_json::Value> {
        let json = self.decrypt_str(ciphertext_b64)?;
        serde_json::from_str(&json).context("parse decrypted ZaloDbAesV1SyncCompat JSON")
    }
}

/// Zalo PC `SecureLocalStorage` cipher (module `igA5`): `"z_ecrp_"` + repeating UTF-16 XOR with `dkey`.
#[derive(Debug, Clone)]
pub struct ZaloSecureLocalStorageCipher {
    basic: ZaloDbBasicCipher,
}

impl ZaloSecureLocalStorageCipher {
    pub fn new(dkey: &str) -> Result<Self> {
        Ok(Self {
            basic: ZaloDbBasicCipher::new(dkey)?,
        })
    }

    pub fn is_encrypted(value: &str) -> bool {
        value.starts_with(ZALO_SECURE_LS_PREFIX)
    }

    pub fn encrypt(&self, plaintext: &str) -> Result<String> {
        Ok(format!(
            "{}{}",
            ZALO_SECURE_LS_PREFIX,
            self.basic.encrypt_str(plaintext)?
        ))
    }

    pub fn decrypt(&self, stored: &str) -> Result<String> {
        let body = stored
            .strip_prefix(ZALO_SECURE_LS_PREFIX)
            .ok_or_else(|| anyhow!("missing {ZALO_SECURE_LS_PREFIX} prefix"))?;
        self.basic.decrypt_str(body)
    }

    pub fn decrypt_or_plain(&self, stored: &str) -> Result<String> {
        if let Some(body) = stored.strip_prefix(ZALO_SECURE_LS_PREFIX) {
            self.basic.decrypt_str(body)
        } else {
            Ok(stored.to_string())
        }
    }
}

/// Decrypt a Zalo PC v0 (`BasicEncryption`) encrypted DB column string.
pub fn decrypt_zalo_v0(key: &str, stored: &str) -> Result<String> {
    ZaloDbBasicCipher::new(key)?.decrypt_str(stored)
}

/// Decrypt a Zalo PC v1 (`AESCBCEncryption`) encrypted DB column string.
/// Tries WebCrypto async PBKDF2-SHA256 AES-256-CBC first, then CryptoJS sync 38-round Rijndael-CBC.
pub fn decrypt_zalo_v1(key: &str, stored: &str) -> Result<String> {
    ZaloDbAesV1WebCrypto::new(key)
        .decrypt_str(stored)
        .or_else(|_| ZaloDbAesV1SyncCompat::new(key).decrypt_str(stored))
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

    #[test]
    fn test_auto_inflate_both_zlib_and_gzip() {
        let sample = b"{\"msg\":\"Xin chao Zalo PC 26.11.12\",\"ok\":true}";
        let z = zlib_deflate(sample).unwrap();
        let g = gzip_deflate(sample).unwrap();
        assert_eq!(&g[..2], &[0x1f, 0x8b]);
        assert_eq!(auto_inflate(&z).unwrap(), sample);
        assert_eq!(auto_inflate(&g).unwrap(), sample);
        assert_eq!(zlib_inflate(&g).unwrap(), sample);
    }

    #[test]
    fn test_socket_decrypt_mode1_and_mode2_with_gzip() {
        let key_b64 = B64.encode([0x55u8; 32]);
        let sample = r#"{"error_code":0,"data":{"msgs":[{"content":"Gzip WS frame ❤️"}]}}"#;
        for mode in [encrypt_type::COMPRESSED_BASE64, encrypt_type::AES_GCM_ZLIB] {
            let wire = encrypt_socket_payload_gzip(sample, mode, Some(&key_b64)).unwrap();
            let decoded = decrypt_socket_payload(&wire, mode, Some(&key_b64)).unwrap();
            assert_eq!(decoded, sample, "gzip failed for mode {mode}");
        }
    }

    #[test]
    fn test_zpw_sek_16_24_32_bytes() {
        for len in [16usize, 24, 32] {
            let key_b64 = B64.encode(vec![0x33u8; len]);
            let cipher = ZpwSekCipher::from_base64(&key_b64).unwrap();
            let orig = r#"{"hello":"world","len":true}"#;
            let ct = cipher.encode_aes(orig).unwrap();
            assert_eq!(cipher.decode_aes(&ct).unwrap(), orig);
        }
    }

    #[test]
    fn test_zalo_db_basic_cipher_roundtrip() {
        let c = ZaloDbBasicCipher::new("dkey_9876543210").unwrap();
        let v = serde_json::json!({"text": "Tiếng Việt có dấu 🚀", "n": 42});
        let enc = c.encrypt_value(&v).unwrap();
        assert_ne!(enc, v.to_string());
        assert_eq!(c.decrypt_value(&enc).unwrap(), v);
        assert_eq!(decrypt_zalo_v0("dkey_9876543210", &enc).unwrap(), serde_json::to_string(&v).unwrap());
    }

    #[test]
    fn test_zalo_db_aes_v1_webcrypto_roundtrip() {
        let c = ZaloDbAesV1WebCrypto::new("test-secret-key");
        let v = serde_json::json!({"content": "Xin chào Zalo 26.11.12!"});
        let ct = c.encrypt_value(&v).unwrap();
        assert!(!ct.starts_with("v1:"));
        assert_eq!(c.decrypt_value(&ct).unwrap(), v);
        assert_eq!(decrypt_zalo_v1("test-secret-key", &ct).unwrap(), serde_json::to_string(&v).unwrap());
    }

    #[test]
    fn test_zalo_db_aes_v1_sync_compat_exact_cryptojs_vector() {
        // Exact reference vector produced directly by Zalo PC utility-process-sqlite.js NFKh CryptoJS
        let c = ZaloDbAesV1SyncCompat::new("test-secret-key");
        assert_eq!(
            hex::encode(c.derived_key_bytes()),
            "a707b74e030435602fb840ea6776848e3534db7111fb620e908558e6fcb410d0\
             789041b792e9c3ff845882f8556b7eb2da4eaf1ac92eb00d19e734c9dc7d384d\
             a03e6b573db58963f1fc35222b38228ac47b20c6ae0cd81ad30c10bc2e00531a\
             53296407eaf6ca4dd295f6f1deacef935f512cec2b16ca329df56dbe303e4573"
        );
        let pt = "\"Xin chào Zalo 26.11.12!\"";
        let expected_b64 = "oxj6HMmywJwYLvuo4kUjXOHNdCq0IUiarezpf3GESg0=";
        assert_eq!(c.encrypt_str(pt).unwrap(), expected_b64);
        assert_eq!(c.decrypt_str(expected_b64).unwrap(), pt);
        assert_eq!(decrypt_zalo_v1("test-secret-key", expected_b64).unwrap(), pt);
    }

    #[test]
    fn test_zalo_secure_local_storage_cipher() {
        let c = ZaloSecureLocalStorageCipher::new("uin_dkey_secret").unwrap();
        let enc = c.encrypt("citv").unwrap();
        assert!(ZaloSecureLocalStorageCipher::is_encrypted(&enc));
        assert!(enc.starts_with("z_ecrp_"));
        assert_eq!(c.decrypt(&enc).unwrap(), "citv");
        assert_eq!(c.decrypt_or_plain("plain_val").unwrap(), "plain_val");
    }
}
