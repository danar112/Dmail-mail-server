use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, Generate, Key, KeyInit},
};
use sha2::{Digest, Sha256};

const ENCRYPTED_SECRET_PREFIX: &str = "v1:";
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MasterKeyError {
    InvalidLength,
    InvalidHex,
}

impl std::fmt::Display for MasterKeyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidLength => {
                formatter.write_str("master key must be exactly 64 hexadecimal characters")
            }
            Self::InvalidHex => {
                formatter.write_str("master key contains non-hexadecimal characters")
            }
        }
    }
}

impl std::error::Error for MasterKeyError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    Random,
    InvalidFormat,
    Encrypt,
    Decrypt,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Random => formatter.write_str("secure random number generation failed"),
            Self::InvalidFormat => formatter.write_str("encrypted value has an invalid format"),
            Self::Encrypt => formatter.write_str("encryption failed"),
            Self::Decrypt => formatter.write_str("decryption failed"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// 256-bit key used to encrypt secrets at rest with ChaCha20-Poly1305.
#[derive(Clone)]
pub struct MasterKey([u8; 32]);

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MasterKey([redacted])")
    }
}

impl MasterKey {
    /// Parse a 64-character hexadecimal key, for example from `openssl rand -hex 32`.
    pub fn from_hex(value: &str) -> Result<Self, MasterKeyError> {
        let bytes = value.trim().as_bytes();
        if bytes.len() != 64 {
            return Err(MasterKeyError::InvalidLength);
        }

        let mut key = [0_u8; 32];
        for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
            let high = hex_nibble(pair[0]).ok_or(MasterKeyError::InvalidHex)?;
            let low = hex_nibble(pair[1]).ok_or(MasterKeyError::InvalidHex)?;
            key[index] = (high << 4) | low;
        }
        Ok(Self(key))
    }

    fn cipher_key(&self) -> Key<ChaCha20Poly1305> {
        Key::<ChaCha20Poly1305>::from(self.0)
    }

    /// Encrypt a small secret and return a versioned, URL-safe string.
    pub fn encrypt_secret(&self, plaintext: &[u8]) -> Result<String, CryptoError> {
        let cipher = ChaCha20Poly1305::new(&self.cipher_key());
        let nonce: Nonce = Nonce::try_generate().map_err(|_| CryptoError::Random)?;
        let ciphertext = cipher
            .encrypt(&nonce, plaintext)
            .map_err(|_| CryptoError::Encrypt)?;

        let mut payload = Vec::with_capacity(NONCE_BYTES + ciphertext.len());
        payload.extend_from_slice(nonce.as_ref());
        payload.extend_from_slice(&ciphertext);

        Ok(format!(
            "{ENCRYPTED_SECRET_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(payload)
        ))
    }

    /// Decrypt a value created by [`MasterKey::encrypt_secret`].
    pub fn decrypt_secret(&self, encoded: &str) -> Result<Vec<u8>, CryptoError> {
        let payload = encoded
            .strip_prefix(ENCRYPTED_SECRET_PREFIX)
            .ok_or(CryptoError::InvalidFormat)
            .and_then(|value| {
                URL_SAFE_NO_PAD
                    .decode(value)
                    .map_err(|_| CryptoError::InvalidFormat)
            })?;

        if payload.len() < NONCE_BYTES + TAG_BYTES {
            return Err(CryptoError::InvalidFormat);
        }

        let (nonce_bytes, ciphertext) = payload.split_at(NONCE_BYTES);
        let nonce = Nonce::try_from(nonce_bytes).map_err(|_| CryptoError::InvalidFormat)?;
        let cipher = ChaCha20Poly1305::new(&self.cipher_key());

        cipher
            .decrypt(&nonce, ciphertext)
            .map_err(|_| CryptoError::Decrypt)
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Generate a 256-bit random token encoded as URL-safe base64 without padding.
pub fn generate_token() -> Result<String, CryptoError> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| CryptoError::Random)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Hash a bearer token before storing it in the database.
pub fn hash_token(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
}

/// Generate cryptographically secure random bytes.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut bytes = [0_u8; N];
    getrandom::fill(&mut bytes).map_err(|_| CryptoError::Random)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key(seed: u8) -> MasterKey {
        MasterKey([seed; 32])
    }

    #[test]
    fn parses_hex_master_keys() {
        let hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        let key = MasterKey::from_hex(hex).expect("valid key should parse");
        assert_eq!(key.0[0], 0x00);
        assert_eq!(key.0[31], 0x1f);

        assert!(matches!(
            MasterKey::from_hex("abcd"),
            Err(MasterKeyError::InvalidLength)
        ));
        assert!(matches!(
            MasterKey::from_hex(&"zz".repeat(32)),
            Err(MasterKeyError::InvalidHex)
        ));
    }

    #[test]
    fn encrypts_and_decrypts_secrets_with_a_fresh_nonce() {
        let key = test_key(7);
        let plaintext = b"totp-secret";

        let first = key
            .encrypt_secret(plaintext)
            .expect("encryption should work");
        let second = key
            .encrypt_secret(plaintext)
            .expect("encryption should work");

        assert!(first.starts_with("v1:"));
        assert_ne!(first, second);
        assert_eq!(
            key.decrypt_secret(&first).expect("decryption should work"),
            plaintext
        );
    }

    #[test]
    fn rejects_tampered_or_wrong_key_ciphertexts() {
        let key = test_key(7);
        let encrypted = key
            .encrypt_secret(b"totp-secret")
            .expect("encryption should work");

        let mut tampered = encrypted.clone();
        let last = tampered.pop().expect("ciphertext is not empty");
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(key.decrypt_secret(&tampered).is_err());
        assert!(key.decrypt_secret("not-encrypted").is_err());
        assert!(test_key(8).decrypt_secret(&encrypted).is_err());
    }

    #[test]
    fn tokens_are_random_and_hashable() {
        let first = generate_token().expect("token should generate");
        let second = generate_token().expect("token should generate");

        assert_ne!(first, second);
        assert!(!first.is_empty());
        assert_eq!(hash_token(&first), hash_token(&first));
        assert_ne!(hash_token(&first), hash_token(&second));
    }
}
