use aes::cipher::KeyIvInit;
use aes::cipher::{generic_array::GenericArray, typenum::U16, BlockDecryptMut, BlockEncryptMut};
use aes_gcm::{
    aead::{Aead, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use chacha20poly1305::ChaCha20Poly1305;
use sha2::{Digest, Sha256};
use thiserror::Error;

// ─── Cipher kind ────────────────────────────────────────────────────────────

/// Supported cipher algorithms, matching openppp2 configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherKind {
    Aes128Cfb,
    Aes256Cfb,
    Aes256Gcm,
    Chacha20Poly1305,
}

impl CipherKind {
    /// Parse from the string used in `appsettings.json` (e.g. `"aes-128-cfb"`).
    pub fn from_config_str(s: &str) -> Option<Self> {
        match s.to_lowercase().replace(['-', '_'], "") {
            s if s == "aes128cfb" => Some(Self::Aes128Cfb),
            s if s == "aes256cfb" => Some(Self::Aes256Cfb),
            s if s == "aes256gcm" => Some(Self::Aes256Gcm),
            s if s == "chacha20poly1305" => Some(Self::Chacha20Poly1305),
            _ => None,
        }
    }

    pub fn key_len(&self) -> usize {
        match self {
            Self::Aes128Cfb => 16,
            Self::Aes256Cfb | Self::Aes256Gcm => 32,
            Self::Chacha20Poly1305 => 32,
        }
    }

    pub fn iv_len(&self) -> usize {
        match self {
            Self::Aes128Cfb | Self::Aes256Cfb => 16,
            Self::Aes256Gcm => 12,
            Self::Chacha20Poly1305 => 12,
        }
    }
}

// ─── Ciphertext engine ──────────────────────────────────────────────────────

/// A reusable cipher engine that wraps key material and algorithm choice.
pub struct Ciphertext {
    kind: CipherKind,
    key: Vec<u8>,
    use_delta: bool,
    use_shuffle: bool,
}

impl Ciphertext {
    /// Create a new cipher engine from raw key bytes.
    pub fn new(kind: CipherKind, key: Vec<u8>) -> Self {
        Self {
            kind,
            key,
            use_delta: false,
            use_shuffle: false,
        }
    }

    /// Create from configuration strings (algorithm name + base64-ish key).
    pub fn from_config(alg: &str, key_str: &str) -> Result<Self, CryptoError> {
        let kind = CipherKind::from_config_str(alg)
            .ok_or_else(|| CryptoError::UnsupportedCipher(alg.to_string()))?;
        let key = derive_key(key_str.as_bytes(), kind.key_len());
        Ok(Self::new(kind, key))
    }

    /// Enable/disable delta encoding.
    pub fn set_delta(mut self, enabled: bool) -> Self {
        self.use_delta = enabled;
        self
    }

    /// Enable/disable data shuffling.
    pub fn set_shuffle(mut self, enabled: bool) -> Self {
        self.use_shuffle = enabled;
        self
    }

    pub fn kind(&self) -> CipherKind {
        self.kind
    }

    // ── Encryption ──────────────────────────────────────────────────────

    /// Encrypt a plaintext buffer. Returns `(iv, ciphertext)`.
    ///
    /// For GCM/ChaCha20 modes, the IV/nonce is randomly generated and prepended
    /// in the *returned* `iv` so the caller may store it alongside the payload.
    /// For CFB modes, a random IV is generated and returned the same way.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        let mut data = plaintext.to_vec();

        // Pre-processing
        if self.use_shuffle {
            shuffle_data(&mut data);
        }
        if self.use_delta {
            delta_encode(&mut data);
        }

        match self.kind {
            CipherKind::Aes128Cfb | CipherKind::Aes256Cfb => {
                let iv = random_iv(self.kind.iv_len());
                let ciphertext = cfb_encrypt(self.kind, &self.key, &iv, &data)?;
                Ok((iv, ciphertext))
            }
            CipherKind::Aes256Gcm => {
                let cipher = Aes256Gcm::new_from_slice(&self.key)
                    .map_err(|_| CryptoError::InvalidKeyLength)?;
                let nonce_arr: [u8; 12] = random_fixed_iv();
                let nonce = Nonce::from_slice(&nonce_arr);
                let ct = cipher
                    .encrypt(nonce, data.as_ref())
                    .map_err(|_| CryptoError::EncryptionFailed)?;
                Ok((nonce_arr.to_vec(), ct))
            }
            CipherKind::Chacha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(&self.key)
                    .map_err(|_| CryptoError::InvalidKeyLength)?;
                let nonce_arr: [u8; 12] = random_fixed_iv();
                let nonce = chacha20poly1305::Nonce::from_slice(&nonce_arr);
                let ct = cipher
                    .encrypt(nonce, data.as_ref())
                    .map_err(|_| CryptoError::EncryptionFailed)?;
                Ok((nonce_arr.to_vec(), ct))
            }
        }
    }

    /// Decrypt a ciphertext buffer given its IV.
    pub fn decrypt(&self, iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let data = match self.kind {
            CipherKind::Aes128Cfb | CipherKind::Aes256Cfb => {
                cfb_decrypt(self.kind, &self.key, iv, ciphertext)?
            }
            CipherKind::Aes256Gcm => {
                let cipher = Aes256Gcm::new_from_slice(&self.key)
                    .map_err(|_| CryptoError::InvalidKeyLength)?;
                let nonce = Nonce::from_slice(iv);
                cipher
                    .decrypt(nonce, ciphertext)
                    .map_err(|_| CryptoError::DecryptionFailed)?
            }
            CipherKind::Chacha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(&self.key)
                    .map_err(|_| CryptoError::InvalidKeyLength)?;
                let nonce = chacha20poly1305::Nonce::from_slice(iv);
                cipher
                    .decrypt(nonce, ciphertext)
                    .map_err(|_| CryptoError::DecryptionFailed)?
            }
        };

        let mut result = data;

        // Post-processing (reverse order of encrypt)
        if self.use_delta {
            delta_decode(&mut result);
        }
        if self.use_shuffle {
            unshuffle_data(&mut result);
        }

        Ok(result)
    }

    /// Convenience: encrypt and combine IV + ciphertext into a single blob.
    pub fn encrypt_packed(&self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let (iv, ct) = self.encrypt(plaintext)?;
        let mut out = iv;
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Convenience: decrypt from a combined IV + ciphertext blob.
    pub fn decrypt_packed(&self, combined: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let iv_len = self.kind.iv_len();
        if combined.len() < iv_len {
            return Err(CryptoError::InvalidData);
        }
        let (iv, ct) = combined.split_at(iv_len);
        self.decrypt(iv, ct)
    }
}

// ─── CFB helpers (aes + cfb-mode crates) ────────────────────────────────────

/// AES block size (always 16 bytes).
const AES_BLOCK_SIZE: usize = 16;

fn cfb_encrypt(
    kind: CipherKind,
    key: &[u8],
    iv: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match kind {
        CipherKind::Aes128Cfb => {
            let mut cipher = cfb_mode::Encryptor::<aes::Aes128>::new_from_slices(key, iv)
                .map_err(|_| CryptoError::InvalidKeyLength)?;
            Ok(cfb_transform_enc(&mut cipher, data))
        }
        CipherKind::Aes256Cfb => {
            let mut cipher = cfb_mode::Encryptor::<aes::Aes256>::new_from_slices(key, iv)
                .map_err(|_| CryptoError::InvalidKeyLength)?;
            Ok(cfb_transform_enc(&mut cipher, data))
        }
        _ => Err(CryptoError::UnsupportedOperation),
    }
}

fn cfb_decrypt(
    kind: CipherKind,
    key: &[u8],
    iv: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match kind {
        CipherKind::Aes128Cfb => {
            let mut cipher = cfb_mode::Decryptor::<aes::Aes128>::new_from_slices(key, iv)
                .map_err(|_| CryptoError::InvalidKeyLength)?;
            Ok(cfb_transform_dec(&mut cipher, data))
        }
        CipherKind::Aes256Cfb => {
            let mut cipher = cfb_mode::Decryptor::<aes::Aes256>::new_from_slices(key, iv)
                .map_err(|_| CryptoError::InvalidKeyLength)?;
            Ok(cfb_transform_dec(&mut cipher, data))
        }
        _ => Err(CryptoError::UnsupportedOperation),
    }
}

/// Encrypt data with a CFB-mode encryptor block by block.
///
/// CFB is a streaming mode: it does not require padding.  We process full
/// blocks, then handle any remaining bytes by generating one more keystream
/// block and XORing with the remainder.
fn cfb_transform_enc<C>(cipher: &mut C, data: &[u8]) -> Vec<u8>
where
    C: BlockEncryptMut<BlockSize = U16>,
{
    let mut buf = data.to_vec();
    let n_full = buf.len() / AES_BLOCK_SIZE;

    for i in 0..n_full {
        let offset = i * AES_BLOCK_SIZE;
        let mut block: GenericArray<u8, U16> = GenericArray::default();
        block
            .as_mut_slice()
            .copy_from_slice(&buf[offset..offset + AES_BLOCK_SIZE]);
        cipher.encrypt_block_mut(&mut block);
        buf[offset..offset + AES_BLOCK_SIZE].copy_from_slice(&block);
    }

    let rem = buf.len() % AES_BLOCK_SIZE;
    if rem > 0 {
        let mut ks_block: GenericArray<u8, U16> = GenericArray::default();
        cipher.encrypt_block_mut(&mut ks_block);
        let offset = n_full * AES_BLOCK_SIZE;
        for i in 0..rem {
            buf[offset + i] ^= ks_block[i];
        }
    }

    buf
}

/// Decrypt data with a CFB-mode decryptor block by block.
fn cfb_transform_dec<C>(cipher: &mut C, data: &[u8]) -> Vec<u8>
where
    C: BlockDecryptMut<BlockSize = U16>,
{
    let mut buf = data.to_vec();
    let n_full = buf.len() / AES_BLOCK_SIZE;

    for i in 0..n_full {
        let offset = i * AES_BLOCK_SIZE;
        let mut block: GenericArray<u8, U16> = GenericArray::default();
        block
            .as_mut_slice()
            .copy_from_slice(&buf[offset..offset + AES_BLOCK_SIZE]);
        cipher.decrypt_block_mut(&mut block);
        buf[offset..offset + AES_BLOCK_SIZE].copy_from_slice(&block);
    }

    let rem = buf.len() % AES_BLOCK_SIZE;
    if rem > 0 {
        let mut ks_block: GenericArray<u8, U16> = GenericArray::default();
        cipher.decrypt_block_mut(&mut ks_block);
        let offset = n_full * AES_BLOCK_SIZE;
        for i in 0..rem {
            buf[offset + i] ^= ks_block[i];
        }
    }

    buf
}

// ─── Delta encode / decode ──────────────────────────────────────────────────

/// Simple XOR-delta encoding: each byte is the XOR of itself and the previous
/// encoded byte (with an initial seed of 0).
pub fn delta_encode(data: &mut [u8]) {
    let mut prev: u8 = 0;
    for b in data.iter_mut() {
        let tmp = *b;
        *b ^= prev;
        prev = tmp;
    }
}

/// Reverse of `delta_encode`.
pub fn delta_decode(data: &mut [u8]) {
    let mut prev: u8 = 0;
    for b in data.iter_mut() {
        let new_val = *b ^ prev;
        prev = new_val;
        *b = new_val;
    }
}

// ─── Data shuffling ─────────────────────────────────────────────────────────

/// Simple byte shuffling: swap pairs at even/odd positions.
pub fn shuffle_data(data: &mut [u8]) {
    for chunk in data.chunks_mut(2) {
        if chunk.len() == 2 {
            chunk.swap(0, 1);
        }
    }
}

/// Reverse of shuffle_data.
pub fn unshuffle_data(data: &mut [u8]) {
    shuffle_data(data) // symmetric
}

// ─── Key derivation ─────────────────────────────────────────────────────────

/// Derive a key from a password string using SHA-256 (repeated if needed).
pub fn derive_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(password);
    let hash = hasher.finalize();
    let mut key = hash.to_vec();
    while key.len() < key_len {
        let mut h = Sha256::new();
        h.update(&key);
        key.extend_from_slice(&h.finalize());
    }
    key.truncate(key_len);
    key
}

/// Generate a random IV of the given length using OsRng.
pub fn random_iv(len: usize) -> Vec<u8> {
    use rand::RngCore;
    let mut iv = vec![0u8; len];
    OsRng.fill_bytes(&mut iv);
    iv
}

fn random_fixed_iv() -> [u8; 12] {
    use rand::RngCore;
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);
    iv
}

// ─── Errors ─────────────────────────────────────────────────────────────────

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Unsupported cipher: {0}")]
    UnsupportedCipher(String),
    #[error("Invalid key length")]
    InvalidKeyLength,
    #[error("Encryption failed")]
    EncryptionFailed,
    #[error("Decryption failed")]
    DecryptionFailed,
    #[error("Invalid data")]
    InvalidData,
    #[error("Unsupported operation for this cipher mode")]
    UnsupportedOperation,
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cipher_kind_parse() {
        assert_eq!(
            CipherKind::from_config_str("aes-128-cfb"),
            Some(CipherKind::Aes128Cfb)
        );
        assert_eq!(
            CipherKind::from_config_str("aes-256-cfb"),
            Some(CipherKind::Aes256Cfb)
        );
        assert_eq!(
            CipherKind::from_config_str("aes-256-gcm"),
            Some(CipherKind::Aes256Gcm)
        );
        assert_eq!(
            CipherKind::from_config_str("chacha20-poly1305"),
            Some(CipherKind::Chacha20Poly1305)
        );
        assert_eq!(CipherKind::from_config_str("unknown"), None);
    }

    #[test]
    fn test_delta_roundtrip() {
        let mut data = vec![1u8, 2, 3, 4, 5, 0, 255, 128];
        let original = data.clone();
        delta_encode(&mut data);
        delta_decode(&mut data);
        assert_eq!(data, original);
    }

    #[test]
    fn test_shuffle_roundtrip() {
        let mut data = vec![1u8, 2, 3, 4, 5, 6];
        let original = data.clone();
        shuffle_data(&mut data);
        assert_ne!(data, original);
        unshuffle_data(&mut data);
        assert_eq!(data, original);
    }

    #[test]
    fn test_key_derivation() {
        let key = derive_key(b"test-password", 32);
        assert_eq!(key.len(), 32);
        // Same password → same key
        let key2 = derive_key(b"test-password", 32);
        assert_eq!(key, key2);
        // Different password → different key
        let key3 = derive_key(b"other-password", 32);
        assert_ne!(key, key3);
    }

    #[test]
    fn test_aes256gcm_roundtrip() {
        let key = derive_key(b"my-secret-key", 32);
        let cipher = Ciphertext::new(CipherKind::Aes256Gcm, key);
        let plaintext = b"Hello, PPP PRIVATE NETWORK!";
        let encrypted = cipher.encrypt_packed(plaintext).unwrap();
        let decrypted = cipher.decrypt_packed(&encrypted).unwrap();
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn test_aes128cfb_roundtrip() {
        let key = derive_key(b"my-secret-key", 16);
        let cipher = Ciphertext::new(CipherKind::Aes128Cfb, key);
        let plaintext = b"CFB mode test data";
        let encrypted = cipher.encrypt_packed(plaintext).unwrap();
        let decrypted = cipher.decrypt_packed(&encrypted).unwrap();
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn test_aes256cfb_roundtrip() {
        let key = derive_key(b"my-secret-key", 32);
        let cipher = Ciphertext::new(CipherKind::Aes256Cfb, key);
        let plaintext = b"AES-256-CFB roundtrip";
        let encrypted = cipher.encrypt_packed(plaintext).unwrap();
        let decrypted = cipher.decrypt_packed(&encrypted).unwrap();
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn test_chacha20poly1305_roundtrip() {
        let key = derive_key(b"my-secret-key", 32);
        let cipher = Ciphertext::new(CipherKind::Chacha20Poly1305, key);
        let plaintext = b"ChaCha20-Poly1305 test";
        let encrypted = cipher.encrypt_packed(plaintext).unwrap();
        let decrypted = cipher.decrypt_packed(&encrypted).unwrap();
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn test_cipher_with_shuffle_and_delta() {
        let key = derive_key(b"composite-test", 32);
        let cipher = Ciphertext::new(CipherKind::Aes256Gcm, key)
            .set_shuffle(true)
            .set_delta(true);
        let plaintext = b"Composite encoding + encryption test";
        let encrypted = cipher.encrypt_packed(plaintext).unwrap();
        let decrypted = cipher.decrypt_packed(&encrypted).unwrap();
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn test_from_config() {
        let cipher = Ciphertext::from_config("aes-256-gcm", "my-key").unwrap();
        assert_eq!(cipher.kind(), CipherKind::Aes256Gcm);
        let plaintext = b"config test";
        let enc = cipher.encrypt_packed(plaintext).unwrap();
        let dec = cipher.decrypt_packed(&enc).unwrap();
        assert_eq!(&dec, plaintext);
    }
}
