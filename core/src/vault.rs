//! Key derivation, sealing and opening. See docs/CRYPTO-SPEC.md, sections 4 to 7.

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::{Zeroize, Zeroizing};

use crate::format::{padded_len, Header, KdfParams, HEADER_LEN, TAG_LEN};
use crate::kdf::{argon2id, KdfError};
use crate::Error;

const MASTER_LABEL: &[u8] = b"personal-vault/v1/master";
const SNAPSHOT_LABEL: &[u8] = b"personal-vault/v1/snapshot";

pub const MAX_PASSWORD_LEN: usize = 1024;

/// The only secret kept while a vault is unlocked. Wiped on drop.
pub struct MasterKey(Zeroizing<[u8; 64]>);

impl MasterKey {
    /// Copies the key straight into the wiping wrapper. Taking a reference
    /// instead of a value means no bare copy is left on the caller's stack;
    /// wiping the source is up to the caller.
    pub fn copy_from(bytes: &[u8; 64]) -> MasterKey {
        let mut key = Zeroizing::new([0u8; 64]);
        key.copy_from_slice(bytes);
        MasterKey(key)
    }

    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

/// Never prints key material.
impl core::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

/// `password` must already be NFC-normalised UTF-8; the platform layer does that.
pub fn derive_master(
    password: &[u8],
    secret_key: &[u8; 32],
    kdf_salt: &[u8; 16],
    params: &KdfParams,
) -> Result<MasterKey, Error> {
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return Err(Error::Input);
    }
    params.validate()?;

    // ikm = A || secret_key, both exactly 32 bytes.
    let mut ikm = Zeroizing::new([0u8; 64]);
    {
        let (a, key) = ikm.split_at_mut(32);
        let a: &mut [u8; 32] = a.try_into().map_err(|_| Error::Internal)?;
        argon2id(password, kdf_salt, params.m_kib, params.t, params.p, a).map_err(
            |e| match e {
                KdfError::OutOfMemory => Error::OutOfMemory,
                KdfError::Params | KdfError::Argon2 => Error::Internal,
            },
        )?;
        key.copy_from_slice(secret_key);
    }

    let (mut prk, _) = Hkdf::<Sha512>::extract(Some(MASTER_LABEL), ikm.as_ref());
    let master = MasterKey::copy_from(prk.as_ref());
    prk.zeroize();
    Ok(master)
}

/// file_key (32 bytes) followed by nonce (12 bytes).
fn snapshot_keys(master: &MasterKey, snapshot_salt: &[u8; 32]) -> Result<Zeroizing<[u8; 44]>, Error> {
    let mut okm = Zeroizing::new([0u8; 44]);
    Hkdf::<Sha512>::from_prk(master.as_bytes())
        .map_err(|_| Error::Internal)?
        .expand_multi_info(&[SNAPSHOT_LABEL, snapshot_salt], okm.as_mut())
        .map_err(|_| Error::Internal)?;
    Ok(okm)
}

/// Fields of a new snapshot that the caller decides.
pub struct SealParams<'a> {
    pub vault_id: [u8; 16],
    pub revision: u64,
    pub kdf: KdfParams,
    pub kdf_salt: [u8; 16],
    /// 32 fresh random bytes for every call. Never reuse.
    pub snapshot_salt: [u8; 32],
    pub json: &'a [u8],
}

/// Builds a complete vault file. It does not read the result back: that
/// `seal` and `open` agree is established by the tests, and checking a saved
/// copy is the user's step (see the write procedure in the spec).
pub fn seal(master: &MasterKey, params: &SealParams) -> Result<Vec<u8>, Error> {
    if params.revision == 0 {
        return Err(Error::Input);
    }
    params.kdf.validate().map_err(|_| Error::Input)?;
    let n = padded_len(params.json.len()).ok_or(Error::Input)?;

    let header = Header {
        vault_id: params.vault_id,
        revision: params.revision,
        kdf: params.kdf,
        kdf_salt: params.kdf_salt,
        snapshot_salt: params.snapshot_salt,
        ciphertext_len: n as u32,
    };
    let header_bytes = header.to_bytes();

    let mut file = Vec::new();
    file.try_reserve_exact(HEADER_LEN + n + TAG_LEN)
        .map_err(|_| Error::OutOfMemory)?;
    file.extend_from_slice(&header_bytes);
    // payload = json_len || json || zero padding, encrypted in place below.
    file.extend_from_slice(&(params.json.len() as u32).to_be_bytes());
    file.extend_from_slice(params.json);
    file.resize(HEADER_LEN + n, 0);

    let okm = snapshot_keys(master, &params.snapshot_salt)?;
    let cipher = Aes256Gcm::new_from_slice(&okm[..32]).map_err(|_| Error::Internal)?;
    let tag = match cipher.encrypt_in_place_detached(
        Nonce::from_slice(&okm[32..]),
        &header_bytes,
        &mut file[HEADER_LEN..],
    ) {
        Ok(tag) => tag,
        Err(_) => {
            file.zeroize();
            return Err(Error::Internal);
        }
    };
    file.extend_from_slice(&tag);
    Ok(file)
}

/// Read procedure, steps 1 to 7. The returned bytes are the JSON content.
/// Nothing is returned unless the tag verifies.
pub fn open(file: &[u8], master: &MasterKey) -> Result<(Header, Zeroizing<Vec<u8>>), Error> {
    let header = Header::parse(file)?;
    let n = header.ciphertext_len as usize;

    let mut payload = Zeroizing::new(Vec::new());
    payload.try_reserve_exact(n).map_err(|_| Error::OutOfMemory)?;
    payload.extend_from_slice(&file[HEADER_LEN..HEADER_LEN + n]);

    let okm = snapshot_keys(master, &header.snapshot_salt)?;
    let cipher = Aes256Gcm::new_from_slice(&okm[..32]).map_err(|_| Error::Internal)?;
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&okm[32..]),
            &file[..HEADER_LEN],
            payload.as_mut_slice(),
            Tag::from_slice(&file[HEADER_LEN + n..]),
        )
        .map_err(|_| Error::AuthFailed)?;

    // 7. Payload structure.
    let json_len = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    if json_len > n - 4 || payload[4 + json_len..].iter().any(|&b| b != 0) {
        return Err(Error::Malformed);
    }
    // Drop the length prefix and the padding, keeping the buffer wiped on drop.
    payload.copy_within(4..4 + json_len, 0);
    payload[json_len..].zeroize();
    payload.truncate(json_len);
    Ok((header, payload))
}
