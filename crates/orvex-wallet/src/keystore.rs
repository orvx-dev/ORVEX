// Encrypted wallet.keystore format for ORVEX Wallet v0.3.0.
//
// Layout (104 bytes):
//   magic[8]         = b"ORVXKS02"
//   salt[16]         = random per-keystore salt (OsRng)
//   nonce[16]        = random per-keystore nonce (OsRng)
//   ciphertext[32]   = secret_key XOR SHA256(enc_key || nonce)
//   tag[32]          = HMAC-SHA256(mac_key, magic || salt || nonce || ciphertext)
//
// enc_key = PBKDF2-HMAC-SHA256(password, salt, 100_000 rounds, 32 bytes)
// mac_key = SHA256(enc_key || "orvex-keystore-mac-v2")
//
// The tag provides authenticated encryption (encrypt-then-MAC): wrong passwords
// and any tampering with the keystore file are rejected before decryption.

use rand::rngs::OsRng;
use rand::TryRngCore;
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 8] = b"ORVXKS02";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 16;
const SECRET_LEN: usize = 32;
const TAG_LEN: usize = 32;
const KDF_ROUNDS: u32 = 100_000;
const MAC_DOMAIN: &[u8] = b"orvex-keystore-mac-v2";

pub const KEYSTORE_LEN: usize = 8 + SALT_LEN + NONCE_LEN + SECRET_LEN + TAG_LEN;

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block_key = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed: [u8; 32] = Sha256::digest(key).into();
        block_key[..32].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = [0x36u8; BLOCK];
    let mut outer_pad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        inner_pad[i] ^= block_key[i];
        outer_pad[i] ^= block_key[i];
    }

    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(data);
    let inner_hash: [u8; 32] = inner.finalize().into();

    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
    let mut block = Vec::with_capacity(salt.len() + 4);
    block.extend_from_slice(salt);
    block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(password, &block);
    let mut out = u;
    for _ in 1..rounds {
        u = hmac_sha256(password, &u);
        for (a, b) in out.iter_mut().zip(u.iter()) {
            *a ^= *b;
        }
    }
    out
}

fn derive_keys(password: &str, salt: &[u8]) -> ([u8; 32], [u8; 32]) {
    let enc_key = pbkdf2_hmac_sha256(password.as_bytes(), salt, KDF_ROUNDS);
    let mut mac_hasher = Sha256::new();
    mac_hasher.update(enc_key);
    mac_hasher.update(MAC_DOMAIN);
    let mac_key: [u8; 32] = mac_hasher.finalize().into();
    (enc_key, mac_key)
}

fn keystream(enc_key: &[u8; 32], nonce: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(enc_key);
    hasher.update(nonce);
    hasher.update(0u32.to_be_bytes());
    hasher.finalize().into()
}

fn compute_tag(mac_key: &[u8; 32], salt: &[u8], nonce: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    let mut mac = Vec::with_capacity(8 + salt.len() + nonce.len() + ciphertext.len());
    mac.extend_from_slice(MAGIC);
    mac.extend_from_slice(salt);
    mac.extend_from_slice(nonce);
    mac.extend_from_slice(ciphertext);
    hmac_sha256(mac_key, &mac)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Encrypts a 32-byte secp256k1 secret key with a password using random
/// salt/nonce from the OS CSPRNG. Returns the complete keystore file bytes.
pub fn encrypt_secret(secret: &[u8; 32], password: &str) -> Result<Vec<u8>, String> {
    if password.is_empty() {
        return Err("wallet password must not be empty".to_owned());
    }
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    let mut rng = OsRng;
    rng.try_fill_bytes(&mut salt)
        .map_err(|e| format!("failed to gather OS entropy for salt: {e}"))?;
    rng.try_fill_bytes(&mut nonce)
        .map_err(|e| format!("failed to gather OS entropy for nonce: {e}"))?;

    let (enc_key, mac_key) = derive_keys(password, &salt);
    let stream = keystream(&enc_key, &nonce);
    let mut ciphertext = [0u8; SECRET_LEN];
    for i in 0..SECRET_LEN {
        ciphertext[i] = secret[i] ^ stream[i];
    }
    let tag = compute_tag(&mac_key, &salt, &nonce, &ciphertext);

    let mut out = Vec::with_capacity(KEYSTORE_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Decrypts keystore bytes produced by [`encrypt_secret`]. Rejects malformed
/// files, wrong passwords, and tampered ciphertexts.
pub fn decrypt_secret(data: &[u8], password: &str) -> Result<[u8; 32], String> {
    if data.len() != KEYSTORE_LEN {
        return Err("corrupt keystore: unexpected file length".to_owned());
    }
    if &data[..8] != MAGIC {
        return Err("corrupt keystore: unrecognized format".to_owned());
    }

    let salt = &data[8..8 + SALT_LEN];
    let nonce = &data[8 + SALT_LEN..8 + SALT_LEN + NONCE_LEN];
    let ciphertext = &data[8 + SALT_LEN + NONCE_LEN..8 + SALT_LEN + NONCE_LEN + SECRET_LEN];
    let tag = &data[8 + SALT_LEN + NONCE_LEN + SECRET_LEN..];

    let (enc_key, mac_key) = derive_keys(password, salt);
    let expected_tag = compute_tag(&mac_key, salt, nonce, ciphertext);
    if !constant_time_eq(tag, &expected_tag) {
        return Err("wrong wallet password or corrupted keystore".to_owned());
    }

    let stream = keystream(&enc_key, nonce);
    let mut secret = [0u8; 32];
    for i in 0..32 {
        secret[i] = ciphertext[i] ^ stream[i];
    }
    if secret.iter().all(|&b| b == 0) {
        return Err("corrupt keystore: invalid secret key".to_owned());
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keystore_encrypt_decrypt_roundtrip() {
        let secret = [7u8; 32];
        let encrypted = encrypt_secret(&secret, "correct horse battery").unwrap();
        assert_eq!(encrypted.len(), KEYSTORE_LEN);
        assert_ne!(&encrypted[8 + SALT_LEN + NONCE_LEN..8 + SALT_LEN + NONCE_LEN + 32], &secret);

        let decrypted = decrypt_secret(&encrypted, "correct horse battery").unwrap();
        assert_eq!(decrypted, secret);
    }

    #[test]
    fn keystore_same_secret_produces_unique_ciphertext() {
        let secret = [9u8; 32];
        let first = encrypt_secret(&secret, "password123").unwrap();
        let second = encrypt_secret(&secret, "password123").unwrap();
        assert_ne!(first, second, "random salt/nonce must make ciphertext unique");
        assert_eq!(decrypt_secret(&first, "password123").unwrap(), secret);
        assert_eq!(decrypt_secret(&second, "password123").unwrap(), secret);
    }

    #[test]
    fn keystore_rejects_wrong_password() {
        let secret = [11u8; 32];
        let encrypted = encrypt_secret(&secret, "right-password").unwrap();
        assert!(decrypt_secret(&encrypted, "wrong-password").is_err());
    }

    #[test]
    fn keystore_rejects_tampered_ciphertext() {
        let secret = [13u8; 32];
        let mut encrypted = encrypt_secret(&secret, "right-password").unwrap();
        let cipher_index = 8 + SALT_LEN + NONCE_LEN;
        encrypted[cipher_index] ^= 0x01;
        assert!(decrypt_secret(&encrypted, "right-password").is_err());
    }

    #[test]
    fn keystore_rejects_truncated_data() {
        let secret = [15u8; 32];
        let mut encrypted = encrypt_secret(&secret, "right-password").unwrap();
        encrypted.pop();
        assert!(decrypt_secret(&encrypted, "right-password").is_err());
    }
}
