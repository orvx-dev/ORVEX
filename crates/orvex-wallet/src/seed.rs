// Deterministic 12-word recovery phrase (128-bit OsRng entropy + 4-bit
// SHA-256 checksum, standard 2048-word English wordlist) and SHA-256 based
// secp256k1 private key derivation.

use orvex_crypto::public_key_from_secret;
use rand::rngs::OsRng;
use rand::TryRngCore;
use sha2::{Digest, Sha256};

use crate::wordlist::WORDS;

pub const WORD_COUNT: usize = 12;
pub const ENTROPY_BYTES: usize = 16;
const KEY_DOMAIN: &[u8] = b"ORVEX wallet key derivation v1";

/// Generates 128 bits of entropy from the operating system CSPRNG.
pub fn generate_entropy() -> Result<[u8; ENTROPY_BYTES], String> {
    let mut entropy = [0u8; ENTROPY_BYTES];
    let mut rng = OsRng;
    rng.try_fill_bytes(&mut entropy)
        .map_err(|e| format!("failed to gather OS entropy: {e}"))?;
    Ok(entropy)
}

/// Encodes 128 bits of entropy into 12 words using the embedded 2048-word
/// wordlist with a 4-bit SHA-256 checksum (132 bits total = 12 * 11 bits).
pub fn mnemonic_from_entropy(entropy: &[u8; ENTROPY_BYTES]) -> String {
    let mut bits = Vec::with_capacity(132);
    for &byte in entropy {
        for shift in (0..8).rev() {
            bits.push((byte >> shift) & 1);
        }
    }
    let checksum = Sha256::digest(entropy);
    for shift in (4..8).rev() {
        bits.push((checksum[0] >> shift) & 1);
    }

    let mut words = Vec::with_capacity(WORD_COUNT);
    for word_index in 0..WORD_COUNT {
        let mut index = 0usize;
        for bit_index in 0..11 {
            index = (index << 1) | usize::from(bits[word_index * 11 + bit_index]);
        }
        words.push(WORDS[index]);
    }
    words.join(" ")
}

/// Parses and validates a 12-word recovery phrase, returning the original
/// 128 bits of entropy. Rejects wrong word counts, unknown words, and
/// checksum mismatches.
pub fn entropy_from_mnemonic(phrase: &str) -> Result<[u8; ENTROPY_BYTES], String> {
    let words: Vec<String> = phrase
        .split_whitespace()
        .map(|word| word.to_ascii_lowercase())
        .collect();
    if words.len() != WORD_COUNT {
        return Err(format!(
            "expected {WORD_COUNT} words, got {}",
            words.len()
        ));
    }

    let mut bits = Vec::with_capacity(132);
    for (position, word) in words.iter().enumerate() {
        let index = WORDS
            .binary_search(&word.as_str())
            .map_err(|_| format!("word {} ('{}') is not in the wordlist", position + 1, word))?;
        for shift in (0..11).rev() {
            bits.push(((index >> shift) & 1) as u8);
        }
    }

    let mut entropy = [0u8; ENTROPY_BYTES];
    for (byte_index, byte) in entropy.iter_mut().enumerate() {
        let mut value = 0u8;
        for bit_index in 0..8 {
            value = (value << 1) | bits[byte_index * 8 + bit_index];
        }
        *byte = value;
    }

    let checksum = Sha256::digest(entropy);
    let mut expected_bits = [
        (checksum[0] >> 7) & 1,
        (checksum[0] >> 6) & 1,
        (checksum[0] >> 5) & 1,
        (checksum[0] >> 4) & 1,
    ];
    for bit in &mut expected_bits {
        *bit = (*bit != 0) as u8;
    }
    let provided_bits = &bits[128..132];
    if provided_bits != expected_bits {
        return Err("recovery phrase checksum mismatch (check word order/spelling)".to_owned());
    }
    Ok(entropy)
}

/// Derives a valid secp256k1 private key from 128-bit entropy using
/// domain-separated SHA-256. The counter retry guarantees the candidate is a
/// valid curve scalar (non-zero and below the secp256k1 group order).
pub fn secret_from_entropy(entropy: &[u8; ENTROPY_BYTES]) -> Result<[u8; 32], String> {
    for counter in 0u32..1024 {
        let mut hasher = Sha256::new();
        hasher.update(KEY_DOMAIN);
        hasher.update(entropy);
        hasher.update(counter.to_le_bytes());
        let candidate: [u8; 32] = hasher.finalize().into();
        if public_key_from_secret(candidate).is_ok() {
            return Ok(candidate);
        }
    }
    Err("failed to derive a valid secp256k1 private key".to_owned())
}

/// Derives a valid secp256k1 private key directly from a 12-word phrase.
pub fn secret_from_mnemonic(phrase: &str) -> Result<[u8; 32], String> {
    let entropy = entropy_from_mnemonic(phrase)?;
    secret_from_entropy(&entropy)
}

/// Generates a fresh 12-word recovery phrase and matching secp256k1 secret.
pub fn generate_mnemonic_and_secret() -> Result<(String, [u8; 32]), String> {
    let entropy = generate_entropy()?;
    let mnemonic = mnemonic_from_entropy(&entropy);
    let secret = secret_from_entropy(&entropy)?;
    Ok((mnemonic, secret))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_generation_and_restoration_roundtrip() {
        let (mnemonic, secret) = generate_mnemonic_and_secret().unwrap();
        let words: Vec<&str> = mnemonic.split(' ').collect();
        assert_eq!(words.len(), WORD_COUNT);
        assert!(words.iter().all(|w| WORDS.binary_search(w).is_ok()));

        // Restoring from the phrase yields the exact same secret key and a
        // valid compressed public key.
        let restored = secret_from_mnemonic(&mnemonic).unwrap();
        assert_eq!(restored, secret);
        let public_key = public_key_from_secret(restored).unwrap();
        assert_eq!(public_key.len(), 33);
        assert!(public_key[0] == 2 || public_key[0] == 3);

        // Phrase restoration is case-insensitive and tolerates extra spacing.
        let messy = format!("  {}  ", mnemonic.to_uppercase());
        assert_eq!(secret_from_mnemonic(&messy).unwrap(), secret);

        // Entropy round-trip.
        let entropy = entropy_from_mnemonic(&mnemonic).unwrap();
        assert_eq!(mnemonic_from_entropy(&entropy), mnemonic);
    }

    #[test]
    fn twelve_word_phrase_matches_known_bip39_vector() {
        // BIP-39 test vector: 16 zero bytes -> "abandon" x11 + "about".
        let zero_entropy = [0u8; 16];
        let phrase = mnemonic_from_entropy(&zero_entropy);
        assert_eq!(
            phrase,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        );
        assert_eq!(entropy_from_mnemonic(&phrase).unwrap(), zero_entropy);
    }

    #[test]
    fn seed_restoration_rejects_bad_phrase() {
        let (mnemonic, _) = generate_mnemonic_and_secret().unwrap();

        // Wrong word count.
        let short = mnemonic.split(' ').take(11).collect::<Vec<_>>().join(" ");
        assert!(secret_from_mnemonic(&short).is_err());

        // Unknown word.
        let mut words: Vec<&str> = mnemonic.split(' ').collect();
        words[0] = "notaword";
        assert!(secret_from_mnemonic(&words.join(" ")).is_err());

        // Checksum mismatch: the valid zero-entropy vector ends in "about"
        // (checksum 0011); replacing it with "abandon" (checksum 0000) must fail.
        let bad_checksum = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        assert!(secret_from_mnemonic(bad_checksum).is_err());
    }
}
