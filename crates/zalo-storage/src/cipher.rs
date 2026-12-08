//! Multi-key & Zalo PC DB cipher interop layer supporting:
//! - Rust local SQLite field cipher (`v1:<iv>:<ct>` via `LocalFieldCipher`)
//! - Live key rotation (`rekey`) from `imei` to `session.dkey` while retaining prior secrets for reading legacy rows
//! - Zalo PC `BasicEncryption` v0 (`ZaloDbBasicCipher`)
//! - Zalo PC `AESCBCEncryption` v1 (`ZaloDbAesV1WebCrypto` & `ZaloDbAesV1SyncCompat`)
//! - Zalo PC `SecureLocalStorage` (`z_ecrp_` via `ZaloSecureLocalStorageCipher`)

use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::sync::OnceLock;

use zalo_protocol::crypto::{
    LocalFieldCipher, ZaloDbAesV1SyncCompat, ZaloDbAesV1WebCrypto, ZaloDbBasicCipher,
    ZaloSecureLocalStorageCipher, ZALO_SECURE_LS_PREFIX,
};

struct CipherSlot {
    secret: String,
    local: LocalFieldCipher,
    webcrypto_v1: OnceLock<ZaloDbAesV1WebCrypto>,
    sync_v1: OnceLock<ZaloDbAesV1SyncCompat>,
    basic_v0: OnceLock<Option<ZaloDbBasicCipher>>,
    secure_ls: OnceLock<Option<ZaloSecureLocalStorageCipher>>,
}

impl CipherSlot {
    fn new(secret: &str) -> Self {
        Self {
            secret: secret.to_string(),
            local: LocalFieldCipher::from_secret(secret),
            webcrypto_v1: OnceLock::new(),
            sync_v1: OnceLock::new(),
            basic_v0: OnceLock::new(),
            secure_ls: OnceLock::new(),
        }
    }

    fn webcrypto(&self) -> &ZaloDbAesV1WebCrypto {
        self.webcrypto_v1
            .get_or_init(|| ZaloDbAesV1WebCrypto::new(&self.secret))
    }

    fn sync_compat(&self) -> &ZaloDbAesV1SyncCompat {
        self.sync_v1
            .get_or_init(|| ZaloDbAesV1SyncCompat::new(&self.secret))
    }

    fn basic(&self) -> Option<&ZaloDbBasicCipher> {
        self.basic_v0
            .get_or_init(|| ZaloDbBasicCipher::new(&self.secret).ok())
            .as_ref()
    }

    fn secure_ls(&self) -> Option<&ZaloSecureLocalStorageCipher> {
        self.secure_ls
            .get_or_init(|| ZaloSecureLocalStorageCipher::new(&self.secret).ok())
            .as_ref()
    }
}

/// Manages the active encryption key and fallback secrets for seamless login rekeying
/// and transparent reading of Zalo PC encrypted database fields.
pub struct StorageCipher {
    base: CipherSlot,
    primary: CipherSlot,
    fallbacks: Vec<CipherSlot>,
}

impl StorageCipher {
    pub fn new(secret: &str) -> Self {
        Self {
            base: CipherSlot::new(secret),
            primary: CipherSlot::new(secret),
            fallbacks: Vec::new(),
        }
    }

    pub fn rekey(&mut self, new_secret: &str) {
        if new_secret.is_empty() || new_secret == self.primary.secret {
            return;
        }
        if new_secret == self.base.secret {
            let old_primary = std::mem::replace(&mut self.primary, CipherSlot::new(&self.base.secret));
            if old_primary.secret != self.base.secret
                && !self
                    .fallbacks
                    .iter()
                    .any(|s| s.secret == old_primary.secret)
            {
                self.fallbacks.insert(0, old_primary);
            }
            return;
        }
        if let Some(pos) = self.fallbacks.iter().position(|s| s.secret == new_secret) {
            let promoted = self.fallbacks.remove(pos);
            let old_primary = std::mem::replace(&mut self.primary, promoted);
            if old_primary.secret != self.base.secret
                && !self
                    .fallbacks
                    .iter()
                    .any(|s| s.secret == old_primary.secret)
            {
                self.fallbacks.insert(0, old_primary);
            }
        } else {
            let old_primary = std::mem::replace(&mut self.primary, CipherSlot::new(new_secret));
            if old_primary.secret != self.base.secret
                && !self
                    .fallbacks
                    .iter()
                    .any(|s| s.secret == old_primary.secret)
            {
                self.fallbacks.insert(0, old_primary);
            }
        }
    }

    pub fn reset_to_base(&mut self) {
        self.primary = CipherSlot::new(&self.base.secret);
        self.fallbacks.clear();
    }

    pub fn active_secret_fingerprint(&self) -> String {
        zalo_protocol::crypto::sha256_hex(self.primary.secret.as_bytes())
    }

    fn all_slots(&self) -> impl Iterator<Item = &CipherSlot> {
        let include_base = self.primary.secret != self.base.secret
            && !self.fallbacks.iter().any(|s| s.secret == self.base.secret);
        std::iter::once(&self.primary)
            .chain(self.fallbacks.iter())
            .chain(include_base.then_some(&self.base))
    }

    pub fn encrypt_base_field(&self, plaintext: &str) -> Result<String> {
        self.base.local.encrypt_field(plaintext)
    }

    pub fn encrypt_field(&self, plaintext: &str) -> Result<String> {
        self.primary.local.encrypt_field(plaintext)
    }

    /// Decrypt a stored SQLite field across:
    /// 1. `v1:<iv>:<ct>` (primary key, then any prior fallback keys)
    /// 2. `z_ecrp_<xor>` (Zalo PC `SecureLocalStorage`)
    /// 3. Raw Base64 Zalo PC v1 (`AESCBCEncryption` WebCrypto or CryptoJS sync)
    /// 4. Legacy plaintext passthrough
    pub fn decrypt_field(&self, stored: &str) -> Result<String> {
        if stored.starts_with("v1:") {
            let mut last_err = None;
            for slot in self.all_slots() {
                match slot.local.decrypt_field(stored) {
                    Ok(pt) => return Ok(pt),
                    Err(e) => {
                        if last_err.is_none() {
                            last_err = Some(e);
                        }
                    }
                }
            }
            return Err(last_err.unwrap_or_else(|| anyhow!("failed to decrypt v1 field")));
        }

        if stored.starts_with(ZALO_SECURE_LS_PREFIX) {
            for slot in self.all_slots() {
                if let Some(sls) = slot.secure_ls() {
                    if let Ok(pt) = sls.decrypt(stored) {
                        if is_plausible_utf8_text(&pt) {
                            return Ok(pt);
                        }
                    }
                }
            }
            return Ok(stored.to_string());
        }

        if looks_like_aes_cbc_b64(stored) {
            for slot in self.all_slots() {
                if let Ok(pt) = slot.webcrypto().decrypt_str(stored) {
                    if is_plausible_utf8_text(&pt) {
                        return Ok(pt);
                    }
                }
                if let Ok(pt) = slot.sync_compat().decrypt_str(stored) {
                    if is_plausible_utf8_text(&pt) {
                        return Ok(pt);
                    }
                }
            }
        }

        Ok(stored.to_string())
    }

    pub fn decrypt_zalo_pc_v0(&self, stored: &str) -> Result<String> {
        for slot in self.all_slots() {
            if let Some(basic) = slot.basic() {
                return basic.decrypt_str(stored);
            }
        }
        Err(anyhow!("no non-empty secret configured for Zalo PC v0 decrypt"))
    }

    /// Explicitly decrypt a Zalo PC v1 (`AESCBCEncryption` WebCrypto or CryptoJS sync) DB field.
    pub fn decrypt_zalo_pc_v1(&self, stored: &str) -> Result<String> {
        let mut last_err = None;
        for slot in self.all_slots() {
            match slot.webcrypto().decrypt_str(stored) {
                Ok(pt) => return Ok(pt),
                Err(e) => {
                    if last_err.is_none() {
                        last_err = Some(e);
                    }
                }
            }
            if let Ok(pt) = slot.sync_compat().decrypt_str(stored) {
                return Ok(pt);
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("failed to decrypt Zalo PC v1 field")))
    }

    /// Explicitly decrypt a Zalo PC `SecureLocalStorage` (`z_ecrp_`) entry.
    pub fn decrypt_zalo_pc_secure_ls(&self, stored: &str) -> Result<String> {
        if !stored.starts_with(ZALO_SECURE_LS_PREFIX) {
            return Ok(stored.to_string());
        }
        let mut last_err = None;
        for slot in self.all_slots() {
            if let Some(sls) = slot.secure_ls() {
                match sls.decrypt(stored) {
                    Ok(pt) => return Ok(pt),
                    Err(e) => {
                        if last_err.is_none() {
                            last_err = Some(e);
                        }
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("failed to decrypt Zalo PC z_ecrp_ entry")))
    }
}

fn looks_like_aes_cbc_b64(s: &str) -> bool {
    let t = s.trim();
    if t.len() < 24 || t.len() % 4 != 0 {
        return false;
    }
    if !t
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return false;
    }
    match B64.decode(t) {
        Ok(raw) => raw.len() >= 16 && raw.len() % 16 == 0,
        Err(_) => false,
    }
}

fn is_plausible_utf8_text(s: &str) -> bool {
    !s.chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
}
