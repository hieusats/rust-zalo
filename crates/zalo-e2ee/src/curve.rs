//! Curve25519 / DJB key wire codec and genuine `curve25519_sign` / `curve25519_verify`
//! (`crypto_sign_modified`) matching Zalo PC 26.11.12's `libsignal-protocol.static.js`.

use anyhow::{bail, Result};
use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::montgomery::MontgomeryPoint;
use curve25519_dalek::scalar::Scalar;
use rand::rngs::SysRng;
use rand::TryRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use x25519_dalek::{PublicKey, StaticSecret};

/// Signal / libsignal Curve25519 DJB public key prefix byte (`0x05`).
pub const DJB_TYPE: u8 = 0x05;

/// Clamp a 32-byte Curve25519 private scalar identically to `curve25519-donna` / `libsignal`.
pub fn clamp_curve25519_private(mut key: [u8; 32]) -> [u8; 32] {
    key[0] &= 248;
    key[31] &= 127;
    key[31] |= 64;
    key
}

/// Encode a 32-byte raw Curve25519 Montgomery public key into 33-byte Signal wire format `[0x05 || 32B]`.
pub fn encode_djb_public_key(raw: &[u8; 32]) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = DJB_TYPE;
    out[1..33].copy_from_slice(raw);
    out
}

/// Decode a Curve25519 public key from wire bytes.
/// Accepts standard 33-byte `[0x05 || 32B]` keys as well as 32-byte raw Montgomery keys defensively.
pub fn decode_djb_public_key(bytes: &[u8]) -> Result<[u8; 32]> {
    match bytes.len() {
        33 if bytes[0] == DJB_TYPE => {
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes[1..33]);
            Ok(out)
        }
        32 => {
            let mut out = [0u8; 32];
            out.copy_from_slice(bytes);
            Ok(out)
        }
        len => bail!("invalid Curve25519 public key (len={len})"),
    }
}

/// Normalize a 32-byte or 33-byte public key into canonical 33-byte `[0x05 || 32B]` wire form.
pub fn normalize_djb_public_key(bytes: &[u8]) -> Result<[u8; 33]> {
    let raw = decode_djb_public_key(bytes)?;
    Ok(encode_djb_public_key(&raw))
}

/// Sign `msg` using a 32-byte Curve25519 private key (`crypto_sign_modified`), matching
/// `libsignal.Curve.calculateSignature` byte-for-byte.
pub fn curve25519_sign(priv_32: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let a_bytes = clamp_curve25519_private(*priv_32);
    let a_scalar = Scalar::from_bytes_mod_order(a_bytes);
    let a_point = &a_scalar * ED25519_BASEPOINT_TABLE;
    let a_compressed = a_point.compress().to_bytes();
    let sign_bit = a_compressed[31] & 0x80;

    // Nonce r = SHA-512(clamped_a || msg) mod L (raw clamped 32B key, not reduced mod L)
    let mut r_hasher = Sha512::new();
    r_hasher.update(a_bytes);
    r_hasher.update(msg);
    let r_hash: [u8; 64] = r_hasher.finalize().into();
    let r_scalar = Scalar::from_bytes_mod_order_wide(&r_hash);
    let r_point = &r_scalar * ED25519_BASEPOINT_TABLE;
    let r_compressed = r_point.compress().to_bytes();

    let mut h_hasher = Sha512::new();
    h_hasher.update(r_compressed);
    h_hasher.update(a_compressed);
    h_hasher.update(msg);
    let h_hash: [u8; 64] = h_hasher.finalize().into();
    let h_scalar = Scalar::from_bytes_mod_order_wide(&h_hash);

    // Response S = (r + h * a) mod L, embedding Edwards x-sign bit into sig[63] bit 7
    let s_scalar = r_scalar + h_scalar * a_scalar;
    let mut s_bytes = s_scalar.to_bytes();
    s_bytes[31] |= sign_bit;

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_compressed);
    sig[32..64].copy_from_slice(&s_bytes);
    sig
}

/// Verify a 64-byte `crypto_sign_modified` signature against a 32-byte or 33-byte (`0x05`-prefixed)
/// Curve25519 Montgomery public key, matching `libsignal.Curve.verifySignature`.
pub fn curve25519_verify(pub_32_or_33: &[u8], msg: &[u8], sig: &[u8; 64]) -> bool {
    let Ok(u_bytes) = decode_djb_public_key(pub_32_or_33) else {
        return false;
    };

    let sign_bit = (sig[63] >> 7) & 1;
    let Some(a_point) = MontgomeryPoint(u_bytes).to_edwards(sign_bit) else {
        return false;
    };
    if a_point.is_small_order() {
        return false;
    }
    let a_compressed = a_point.compress().to_bytes();

    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[..32]);
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig[32..64]);
    s_bytes[31] &= 0x7F;

    let s_ct = Scalar::from_canonical_bytes(s_bytes);
    if bool::from(s_ct.is_none()) {
        return false;
    }
    let s_scalar = s_ct.unwrap();

    let mut h_hasher = Sha512::new();
    h_hasher.update(r_bytes);
    h_hasher.update(a_compressed);
    h_hasher.update(msg);
    let h_hash: [u8; 64] = h_hasher.finalize().into();
    let h_scalar = Scalar::from_bytes_mod_order_wide(&h_hash);

    let r_check = EdwardsPoint::vartime_double_scalar_mul_basepoint(&(-h_scalar), &a_point, &s_scalar);
    let r_check_bytes = r_check.compress().to_bytes();

    let diff = r_check_bytes
        .iter()
        .zip(r_bytes.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    diff == 0
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhKeyPair {
    pub public: [u8; 32],
    pub private: [u8; 32],
}

impl DhKeyPair {
    pub fn generate() -> Self {
        let mut raw = [0u8; 32];
        SysRng.try_fill_bytes(&mut raw).expect("OS CSPRNG failure");
        Self::from_private(raw)
    }

    /// Construct a Curve25519 keypair from 32-byte private key material (clamped per Curve25519).
    pub fn from_private(raw_private: [u8; 32]) -> Self {
        let clamped = clamp_curve25519_private(raw_private);
        let secret = StaticSecret::from(clamped);
        let public = PublicKey::from(&secret);
        Self {
            public: public.to_bytes(),
            private: clamped,
        }
    }

    pub fn public_key_33(&self) -> [u8; 33] {
        encode_djb_public_key(&self.public)
    }

    pub fn diffie_hellman(&self, remote_pub: &[u8; 32]) -> [u8; 32] {
        let secret = StaticSecret::from(self.private);
        let remote = PublicKey::from(*remote_pub);
        secret.diffie_hellman(&remote).to_bytes()
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        curve25519_sign(&self.private, msg)
    }
}
