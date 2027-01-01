//! Vault file layout, version 1. See docs/CRYPTO-SPEC.md, section 5.
//!
//! Everything here handles untrusted bytes: fixed offsets, explicit bounds,
//! no allocation and no panics.

use crate::Error;

pub const MAGIC: [u8; 4] = *b"PVLT";
pub const FORMAT_VERSION: u8 = 1;
pub const SUITE: u8 = 1;

pub const HEADER_LEN: usize = 96;
pub const TAG_LEN: usize = 16;
pub const BLOCK: usize = 1024;
pub const MIN_CIPHERTEXT_LEN: usize = BLOCK;
pub const MAX_CIPHERTEXT_LEN: usize = 16 * 1024 * 1024;

/// Argon2id parameters stored in the header.
///
/// They set how expensive one password guess is. The file carries them so
/// that a vault written with older or different settings still opens, and
/// so that the cost can be raised later without a new format version.
/// They are not secret, but they are authenticated: the header is the AAD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB (65 536 = 64 MiB). Every guess has to fill this much
    /// RAM, which is what makes GPU and ASIC attacks expensive. The limit
    /// is what the weakest device, an older iPhone, can allocate.
    pub m_kib: u32,
    /// Number of passes over that memory. Raises the time per guess
    /// linearly without needing more RAM.
    pub t: u32,
    /// Number of lanes (parallelism). It is an input to the hash, so it
    /// changes the result even when the lanes are computed one after
    /// another, as they are in single-threaded WASM.
    pub p: u32,
}

impl KdfParams {
    /// Used when writing a new vault or changing the password:
    /// 64 MiB, 9 passes, 4 lanes.
    pub const DEFAULT: KdfParams = KdfParams { m_kib: 65_536, t: 9, p: 4 };

    /// Lower bounds: a modified file must not be able to talk the reader
    /// into a cheap derivation. (It could not succeed anyway, because the
    /// header is authenticated, but the check costs nothing.)
    pub const MIN_M_KIB: u32 = 32_768;
    pub const MIN_T: u32 = 2;
    /// Upper bounds: a modified file must not be able to make the reader
    /// allocate gigabytes or compute for minutes before the tag is checked.
    pub const MAX_M_KIB: u32 = 262_144;
    pub const MAX_T: u32 = 16;
    /// The number of lanes costs the reader neither memory nor time, so the
    /// range only excludes values that make no sense (0) or that nobody
    /// would choose on purpose.
    pub const MIN_P: u32 = 1;
    pub const MAX_P: u32 = 16;

    /// The range accepted when reading. Must be checked before any allocation.
    pub fn validate(&self) -> Result<(), Error> {
        let ok = (Self::MIN_M_KIB..=Self::MAX_M_KIB).contains(&self.m_kib)
            && (Self::MIN_T..=Self::MAX_T).contains(&self.t)
            && (Self::MIN_P..=Self::MAX_P).contains(&self.p);
        if ok {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub vault_id: [u8; 16],
    pub revision: u64,
    pub kdf: KdfParams,
    pub kdf_salt: [u8; 16],
    pub snapshot_salt: [u8; 32],
    pub ciphertext_len: u32,
}

fn array<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[at..at + N]);
    out
}

fn ciphertext_len_ok(n: usize) -> bool {
    (MIN_CIPHERTEXT_LEN..=MAX_CIPHERTEXT_LEN).contains(&n) && n.is_multiple_of(BLOCK)
}

impl Header {
    /// Steps 1 to 4 of the read procedure, in the order the spec requires.
    /// `file` is the complete file, not just its first 96 bytes.
    pub fn parse(file: &[u8]) -> Result<Header, Error> {
        // 1. Overall length.
        let min = HEADER_LEN + MIN_CIPHERTEXT_LEN + TAG_LEN;
        let max = HEADER_LEN + MAX_CIPHERTEXT_LEN + TAG_LEN;
        if !(min..=max).contains(&file.len()) {
            return Err(Error::Malformed);
        }
        // 2. Magic.
        if file[0..4] != MAGIC {
            return Err(Error::NotAVault);
        }
        // 3. Version and suite.
        if file[4] != FORMAT_VERSION || file[5] != SUITE {
            return Err(Error::UnsupportedVersion);
        }
        // 4. Everything else in the header.
        if file[6..8] != [0, 0] {
            return Err(Error::Malformed);
        }
        let header = Header {
            vault_id: array(file, 8),
            revision: u64::from_be_bytes(array(file, 24)),
            kdf: KdfParams {
                m_kib: u32::from_be_bytes(array(file, 32)),
                t: u32::from_be_bytes(array(file, 36)),
                p: u32::from_be_bytes(array(file, 40)),
            },
            kdf_salt: array(file, 44),
            snapshot_salt: array(file, 60),
            ciphertext_len: u32::from_be_bytes(array(file, 92)),
        };
        if header.revision == 0 {
            return Err(Error::Malformed);
        }
        header.kdf.validate()?;
        let n = header.ciphertext_len as usize;
        if !ciphertext_len_ok(n) || file.len() != HEADER_LEN + n + TAG_LEN {
            return Err(Error::Malformed);
        }
        Ok(header)
    }

    /// The exact header bytes; also the AEAD associated data.
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(&MAGIC);
        out[4] = FORMAT_VERSION;
        out[5] = SUITE;
        out[8..24].copy_from_slice(&self.vault_id);
        out[24..32].copy_from_slice(&self.revision.to_be_bytes());
        out[32..36].copy_from_slice(&self.kdf.m_kib.to_be_bytes());
        out[36..40].copy_from_slice(&self.kdf.t.to_be_bytes());
        out[40..44].copy_from_slice(&self.kdf.p.to_be_bytes());
        out[44..60].copy_from_slice(&self.kdf_salt);
        out[60..92].copy_from_slice(&self.snapshot_salt);
        out[92..96].copy_from_slice(&self.ciphertext_len.to_be_bytes());
        out
    }
}

/// Length of the padded payload for `json_len` bytes of content, or `None`
/// when it would exceed the format limit.
pub fn padded_len(json_len: usize) -> Option<usize> {
    let needed = json_len.checked_add(4)?;
    let padded = needed.checked_add(BLOCK - 1)? / BLOCK * BLOCK;
    if ciphertext_len_ok(padded) {
        Some(padded)
    } else {
        None
    }
}
