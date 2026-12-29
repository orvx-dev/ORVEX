use secp256k1::{Message, PublicKey, SecretKey, ecdsa};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    InvalidSecretKey,
    InvalidPublicKey,
    InvalidSignature,
}

pub fn public_key_from_secret(secret: [u8; 32]) -> Result<[u8; 33], CryptoError> {
    let secret_key =
        SecretKey::from_secret_bytes(secret).map_err(|_| CryptoError::InvalidSecretKey)?;

    let public_key = PublicKey::from_secret_key(&secret_key);

    Ok(public_key.serialize())
}

pub fn sign_digest(secret: [u8; 32], digest: [u8; 32]) -> Result<[u8; 64], CryptoError> {
    let secret_key =
        SecretKey::from_secret_bytes(secret).map_err(|_| CryptoError::InvalidSecretKey)?;

    let message = Message::from_digest(digest);
    let signature = ecdsa::sign(message, &secret_key);

    Ok(signature.serialize_compact())
}

pub fn verify_digest(
    public_key: &[u8],
    digest: [u8; 32],
    signature: &[u8],
) -> Result<bool, CryptoError> {
    let public_key =
        PublicKey::from_slice(public_key).map_err(|_| CryptoError::InvalidPublicKey)?;

    let signature =
        ecdsa::Signature::from_compact(signature).map_err(|_| CryptoError::InvalidSignature)?;

    let message = Message::from_digest(digest);

    Ok(ecdsa::verify(&signature, message, &public_key).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_compressed_public_key() {
        let public_key = public_key_from_secret([1u8; 32]).unwrap();

        assert_eq!(public_key.len(), 33);
        assert!(public_key[0] == 2 || public_key[0] == 3);
    }

    #[test]
    fn signs_and_verifies_digest() {
        let secret = [1u8; 32];
        let digest = [42u8; 32];

        let public_key = public_key_from_secret(secret).unwrap();
        let signature = sign_digest(secret, digest).unwrap();

        assert!(verify_digest(&public_key, digest, &signature).unwrap());
    }

    #[test]
    fn rejects_wrong_digest() {
        let secret = [1u8; 32];
        let public_key = public_key_from_secret(secret).unwrap();
        let signature = sign_digest(secret, [42u8; 32]).unwrap();

        assert!(!verify_digest(&public_key, [43u8; 32], &signature).unwrap());
    }

    #[test]
    fn rejects_invalid_secret_key() {
        assert_eq!(
            public_key_from_secret([0u8; 32]),
            Err(CryptoError::InvalidSecretKey)
        );
    }
}
