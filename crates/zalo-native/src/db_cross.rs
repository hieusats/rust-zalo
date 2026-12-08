//! Linux-native Rust replacement for Zalo's `db-cross-v4` addon
//! (`getVersion`, `parseBinNet`, `decompressAndDecryptDb`, `decompressAndDecryptDb_V2`).
//!
//! Used by Zalo PC's `shared-worker` backup/restore pipeline to parse binary `BinNet` message
//! attachment envelopes and decompress+decrypt cross-platform SQLite backups.

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use flate2::read::{GzDecoder, ZlibDecoder};
use flate2::write::{GzEncoder, ZlibEncoder};
use flate2::Compression;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zalo_protocol::crypto::{
    aes_cbc_decrypt_bytes, aes_cbc_encrypt_bytes, pbkdf2_hmac_sha256, ZALO_DB_FIXED_SALT_IV,
};

const ZDB4_MAGIC: &[u8; 4] = b"ZDB4";
const ZERO_IV: [u8; 16] = [0u8; 16];

/// Compression mode supported by `db_cross` backup containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum DbCompression {
    None = 0,
    Gzip = 1,
    Zlib = 2,
    Zstd = 3,
}

impl DbCompression {
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::Gzip),
            2 => Ok(Self::Zlib),
            3 => Ok(Self::Zstd),
            other => bail!("unknown ZDB4 compression id: {other}"),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gzip => "gzip",
            Self::Zlib => "zlib",
            Self::Zstd => "zstd",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BinNetParseResult {
    /// `0` indicates success (matching Zalo `db-cross-v4` `s.result === 0`).
    pub result: i32,
    pub encoding: String,
    pub data: serde_json::Value,
    pub attachs: Vec<serde_json::Value>,
    pub raw_size: usize,
    pub decoded_size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbDecryptResult {
    pub input: PathBuf,
    pub output: PathBuf,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub compression_detected: String,
    /// `0` indicates success (matching `db-cross-v4/dist/binding.d.ts`).
    pub result: i32,
}

/// Return the version string of the Linux Rust `db-cross-v4` module (`addon.getVersion()`).
pub fn db_cross_version() -> &'static str {
    "4.0.0-linux-rust"
}

fn detect_compression_magic(bytes: &[u8]) -> DbCompression {
    if bytes.len() >= 2 && bytes[0] == 0x1F && bytes[1] == 0x8B {
        DbCompression::Gzip
    } else if bytes.len() >= 4 && bytes[0..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        DbCompression::Zstd
    } else if bytes.len() >= 2
        && bytes[0] == 0x78
        && matches!(bytes[1], 0x01 | 0x5E | 0x9C | 0xDA)
    {
        DbCompression::Zlib
    } else {
        DbCompression::None
    }
}

fn compress_bytes(data: &[u8], mode: DbCompression) -> Result<Vec<u8>> {
    match mode {
        DbCompression::None => Ok(data.to_vec()),
        DbCompression::Gzip => {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(data)?;
            Ok(enc.finish()?)
        }
        DbCompression::Zlib => {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(data)?;
            Ok(enc.finish()?)
        }
        DbCompression::Zstd => Ok(zstd::encode_all(data, 3)?),
    }
}

fn decompress_bytes(data: &[u8], mode: DbCompression) -> Result<Vec<u8>> {
    match mode {
        DbCompression::None => Ok(data.to_vec()),
        DbCompression::Gzip => {
            let mut dec = GzDecoder::new(data);
            let mut out = Vec::new();
            dec.read_to_end(&mut out).context("gzip decompress")?;
            Ok(out)
        }
        DbCompression::Zlib => {
            let mut dec = ZlibDecoder::new(data);
            let mut out = Vec::new();
            dec.read_to_end(&mut out).context("zlib decompress")?;
            Ok(out)
        }
        DbCompression::Zstd => zstd::decode_all(data).context("zstd decompress"),
    }
}

/// Encode a JSON attachment envelope into a `BinNet` byte blob (raw or zstd-compressed).
pub fn encode_bin_net_json(value: &serde_json::Value, compress: DbCompression) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(value)?;
    compress_bytes(&raw, compress)
}

/// Parse a Zalo cross-DB `BinNet` binary payload (`db-cross-v4.parseBinNet`).
/// Supports raw JSON, gzip/zlib/zstd-compressed JSON, and protobuf-style varint/length-delimited wire fields.
pub fn parse_bin_net(bytes: &[u8]) -> Result<BinNetParseResult> {
    if bytes.is_empty() {
        bail!("BinNet payload is empty");
    }

    let comp = detect_compression_magic(bytes);
    let payload = if comp != DbCompression::None {
        decompress_bytes(bytes, comp).context("decompress BinNet payload")?
    } else {
        bytes.to_vec()
    };

    if let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(&payload) {
        let attachs = extract_attachs(&json_val);
        let encoding = if comp == DbCompression::None {
            "json".to_string()
        } else {
            format!("{}+json", comp.name())
        };
        return Ok(BinNetParseResult {
            result: 0,
            encoding,
            data: json_val,
            attachs,
            raw_size: bytes.len(),
            decoded_size: payload.len(),
        });
    }

    let parsed_wire = parse_protobuf_wire(&payload).context("parse BinNet binary wire format")?;
    let attachs = extract_attachs(&parsed_wire);
    let encoding = if comp == DbCompression::None {
        "protobuf-wire".to_string()
    } else {
        format!("{}+protobuf-wire", comp.name())
    };
    Ok(BinNetParseResult {
        result: 0,
        encoding,
        data: parsed_wire,
        attachs,
        raw_size: bytes.len(),
        decoded_size: payload.len(),
    })
}

fn extract_attachs(val: &serde_json::Value) -> Vec<serde_json::Value> {
    if let Some(arr) = val.get("attachs").and_then(|v| v.as_array()) {
        return arr.clone();
    }
    if let Some(single) = val.get("attach") {
        if single.is_array() {
            return single.as_array().cloned().unwrap_or_default();
        }
        if !single.is_null() {
            return vec![single.clone()];
        }
    }
    Vec::new()
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            bail!("unexpected EOF reading varint");
        }
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 64 {
            bail!("varint overflow");
        }
    }
}

fn parse_protobuf_wire(buf: &[u8]) -> Result<serde_json::Value> {
    let mut pos = 0usize;
    let mut map = serde_json::Map::new();
    let mut attachs = Vec::new();

    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num == 0 {
            bail!("invalid field number 0 in BinNet wire stream");
        }
        let val = match wire_type {
            0 => serde_json::Value::from(read_varint(buf, &mut pos)?),
            1 => {
                if pos + 8 > buf.len() {
                    bail!("truncated 64-bit field");
                }
                let n = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
                pos += 8;
                serde_json::Value::from(n)
            }
            2 => {
                let len = read_varint(buf, &mut pos)? as usize;
                if pos + len > buf.len() {
                    bail!("truncated length-delimited field ({len} bytes)");
                }
                let slice = &buf[pos..pos + len];
                pos += len;
                if let Ok(nested_json) = serde_json::from_slice::<serde_json::Value>(slice) {
                    if nested_json.is_object() {
                        attachs.push(nested_json.clone());
                    }
                    nested_json
                } else if let Ok(s) = std::str::from_utf8(slice) {
                    serde_json::Value::String(s.to_string())
                } else {
                    serde_json::Value::String(B64.encode(slice))
                }
            }
            5 => {
                if pos + 4 > buf.len() {
                    bail!("truncated 32-bit field");
                }
                let n = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
                pos += 4;
                serde_json::Value::from(n)
            }
            other => bail!("unsupported wire type {other} at offset {pos}"),
        };

        let key = format!("field_{field_num}");
        if let Some(existing) = map.get_mut(&key) {
            if let Some(arr) = existing.as_array_mut() {
                arr.push(val);
            } else {
                let prev = existing.take();
                *existing = serde_json::Value::Array(vec![prev, val]);
            }
        } else {
            map.insert(key, val);
        }
    }

    if !attachs.is_empty() {
        map.insert("attachs".to_string(), serde_json::Value::Array(attachs));
    }
    Ok(serde_json::Value::Object(map))
}

/// Compress and AES-256-CBC encrypt a database/backup file into the `ZDB4` container format
/// (`ZDB4` + compression byte + 16B salt + 16B IV + AES-256-CBC PKCS7 ciphertext).
pub fn compress_and_encrypt_db(
    input_path: &Path,
    output_path: &Path,
    password: &str,
    compression: DbCompression,
) -> Result<DbDecryptResult> {
    let plaintext = std::fs::read(input_path)
        .with_context(|| format!("read input db {}", input_path.display()))?;
    let compressed = compress_bytes(&plaintext, compression)?;

    let salt = ZALO_DB_FIXED_SALT_IV;
    let mut iv_hasher = Sha256::new();
    iv_hasher.update(password.as_bytes());
    iv_hasher.update(&salt);
    let iv_digest = iv_hasher.finalize();
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&iv_digest[..16]);

    let key = pbkdf2_hmac_sha256(password.as_bytes(), &salt, 1000, 32);
    let ciphertext = aes_cbc_encrypt_bytes(&key, &iv, &compressed)?;

    let mut container = Vec::with_capacity(4 + 1 + 16 + 16 + ciphertext.len());
    container.extend_from_slice(ZDB4_MAGIC);
    container.push(compression as u8);
    container.extend_from_slice(&salt);
    container.extend_from_slice(&iv);
    container.extend_from_slice(&ciphertext);

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(output_path, &container)
        .with_context(|| format!("write encrypted db {}", output_path.display()))?;

    Ok(DbDecryptResult {
        input: input_path.to_path_buf(),
        output: output_path.to_path_buf(),
        input_bytes: plaintext.len() as u64,
        output_bytes: container.len() as u64,
        compression_detected: compression.name().to_string(),
        result: 0,
    })
}

fn try_aes_cbc_decrypt_with_password(ciphertext: &[u8], password: &str) -> Result<Vec<u8>> {
    let pbkdf_key = pbkdf2_hmac_sha256(password.as_bytes(), &ZALO_DB_FIXED_SALT_IV, 1000, 32);
    if let Ok(pt) = aes_cbc_decrypt_bytes(&pbkdf_key, &ZALO_DB_FIXED_SALT_IV, ciphertext) {
        return Ok(pt);
    }
    let sha_key = Sha256::digest(password.as_bytes());
    if let Ok(pt) = aes_cbc_decrypt_bytes(&sha_key, &ZERO_IV, ciphertext) {
        return Ok(pt);
    }
    if matches!(password.len(), 16 | 24 | 32) {
        if let Ok(pt) = aes_cbc_decrypt_bytes(password.as_bytes(), &ZERO_IV, ciphertext) {
            return Ok(pt);
        }
    }
    bail!("AES-CBC decryption failed for supplied password")
}

/// Decompress and decrypt a cross-platform backup DB file (`db-cross-v4.decompressAndDecryptDb`).
/// Supports `ZDB4` containers (gzip/zlib/zstd/none + PBKDF2-HMAC-SHA256 AES-256-CBC),
/// compressed-then-encrypted, and encrypted-then-compressed backup files.
pub fn decompress_and_decrypt_db(
    input_path: &Path,
    output_path: &Path,
    password: &str,
) -> Result<DbDecryptResult> {
    decompress_and_decrypt_db_v2(input_path, output_path, password, |_| {})
}

/// Progress-reporting variant matching `db-cross-v4.decompressAndDecryptDb_V2`.
pub fn decompress_and_decrypt_db_v2<F>(
    input_path: &Path,
    output_path: &Path,
    password: &str,
    mut on_progress: F,
) -> Result<DbDecryptResult>
where
    F: FnMut(&str),
{
    let raw = std::fs::read(input_path)
        .with_context(|| format!("read backup db {}", input_path.display()))?;
    if raw.is_empty() {
        bail!("backup db input file is empty: {}", input_path.display());
    }

    on_progress("read");

    let (plaintext, compression_detected) = if raw.starts_with(ZDB4_MAGIC) && raw.len() >= 37 {
        let comp = DbCompression::from_u8(raw[4])?;
        let salt = &raw[5..21];
        let iv: [u8; 16] = raw[21..37].try_into().unwrap();
        let ct = &raw[37..];
        let key = pbkdf2_hmac_sha256(password.as_bytes(), salt, 1000, 32);
        let decrypted = aes_cbc_decrypt_bytes(&key, &iv, ct)
            .context("decrypt ZDB4 payload (wrong password or corrupt ciphertext)")?;
        on_progress("decrypted");
        let decompressed = decompress_bytes(&decrypted, comp)?;
        on_progress("decompressed");
        (decompressed, comp.name().to_string())
    } else {
        let outer_comp = detect_compression_magic(&raw);
        if outer_comp != DbCompression::None {
            let inflated = decompress_bytes(&raw, outer_comp)?;
            on_progress("decompressed");
            if password.is_empty() || inflated.starts_with(b"SQLite format 3\0") {
                (inflated, outer_comp.name().to_string())
            } else {
                let decrypted = try_aes_cbc_decrypt_with_password(&inflated, password)?;
                on_progress("decrypted");
                (decrypted, outer_comp.name().to_string())
            }
        } else if password.is_empty() {
            (raw.clone(), "none".to_string())
        } else {
            let decrypted = try_aes_cbc_decrypt_with_password(&raw, password)?;
            on_progress("decrypted");
            let inner_comp = detect_compression_magic(&decrypted);
            let final_bytes = if inner_comp != DbCompression::None {
                let out = decompress_bytes(&decrypted, inner_comp)?;
                on_progress("decompressed");
                out
            } else {
                decrypted
            };
            (final_bytes, inner_comp.name().to_string())
        }
    };

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(output_path, &plaintext)
        .with_context(|| format!("write decrypted db {}", output_path.display()))?;
    on_progress("done");

    Ok(DbDecryptResult {
        input: input_path.to_path_buf(),
        output: output_path.to_path_buf(),
        input_bytes: raw.len() as u64,
        output_bytes: plaintext.len() as u64,
        compression_detected,
        result: 0,
    })
}
