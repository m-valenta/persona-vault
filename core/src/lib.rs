//! vault-core — ITERATION 1 PROBE. TEST ONLY.
//!
//! This is not the vault. It exists to prove on real devices that the
//! primitives the vault will need (Argon2id, AES-256-GCM, SHA-512) fit in a
//! small WASM module, load from a Data URI and run with acceptable time and
//! memory. No vault format, no key handling, no secrets.
//!
//! The module has no imports: no WASI, no network, no RNG bridge.

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use sha2::{Digest, Sha512};

pub const ABI_VERSION: u32 = 1;

/// Upper bounds checked before any allocation.
pub const MAX_M_KIB: u32 = 262_144; // 256 MiB
pub const MAX_T: u32 = 10;
pub const MAX_P: u32 = 8;

#[derive(Debug, PartialEq, Eq)]
pub enum KdfError {
    /// Parameters outside the accepted bounds.
    Params,
    /// The memory for Argon2 could not be allocated.
    OutOfMemory,
    /// Argon2 itself rejected the input.
    Argon2,
}

/// Argon2id v1.3 with a 32-byte output. Memory is reserved fallibly, so a
/// device that cannot provide it gets an error instead of an abort.
pub fn argon2id(
    password: &[u8],
    salt: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
    out: &mut [u8; 32],
) -> Result<(), KdfError> {
    if m_kib > MAX_M_KIB || t > MAX_T || p > MAX_P {
        return Err(KdfError::Params);
    }
    let params = Params::new(m_kib, t, p, Some(out.len())).map_err(|_| KdfError::Params)?;
    let blocks = params.block_count();
    let mut memory: Vec<Block> = Vec::new();
    memory
        .try_reserve_exact(blocks)
        .map_err(|_| KdfError::OutOfMemory)?;
    memory.resize(blocks, Block::default());
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password, salt, out, &mut memory)
        .map_err(|_| KdfError::Argon2)
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    Sha512::digest(data).into()
}

/// AES-256-GCM known-answer test (McGrew & Viega, test case 14), encrypt and
/// decrypt, plus a check that a modified tag is rejected.
pub fn aead_selftest() -> bool {
    const CT: [u8; 16] = [
        0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d,
        0x18,
    ];
    const TAG: [u8; 16] = [
        0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9,
        0x19,
    ];
    let cipher = match Aes256Gcm::new_from_slice(&[0u8; 32]) {
        Ok(c) => c,
        Err(_) => return false,
    };
    let nonce = Nonce::from_slice(&[0u8; 12]);

    let mut buf = [0u8; 16];
    let tag = match cipher.encrypt_in_place_detached(nonce, b"", &mut buf) {
        Ok(t) => t,
        Err(_) => return false,
    };
    if buf != CT || tag.as_slice() != TAG {
        return false;
    }

    let mut bad = TAG;
    bad[0] ^= 1;
    let mut probe = buf;
    if cipher
        .decrypt_in_place_detached(nonce, b"", &mut probe, (&bad).into())
        .is_ok()
    {
        return false;
    }

    cipher
        .decrypt_in_place_detached(nonce, b"", &mut buf, (&TAG).into())
        .is_ok()
        && buf == [0u8; 16]
}

/// C ABI used by the HTML bootstrap. Pointers refer to the module's own
/// linear memory; the host obtains buffers through `alloc`.
pub mod ffi {
    use super::*;
    use std::alloc::{alloc as raw_alloc, dealloc as raw_dealloc, Layout};

    #[no_mangle]
    pub extern "C" fn abi_version() -> u32 {
        ABI_VERSION
    }

    #[no_mangle]
    pub extern "C" fn add(a: i32, b: i32) -> i32 {
        a.wrapping_add(b)
    }

    /// Returns null when `len` is zero or the allocation fails.
    #[no_mangle]
    pub extern "C" fn alloc(len: usize) -> *mut u8 {
        match Layout::array::<u8>(len) {
            Ok(layout) if len > 0 => unsafe { raw_alloc(layout) },
            _ => core::ptr::null_mut(),
        }
    }

    /// # Safety
    /// `ptr` must come from `alloc(len)` and must not be used afterwards.
    #[no_mangle]
    pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
        if ptr.is_null() || len == 0 {
            return;
        }
        if let Ok(layout) = Layout::array::<u8>(len) {
            raw_dealloc(ptr, layout);
        }
    }

    /// # Safety
    /// `ptr` must be valid for `len` bytes (or `len` zero), `out` for 64 bytes.
    #[export_name = "sha512"]
    pub unsafe extern "C" fn ffi_sha512(ptr: *const u8, len: usize, out: *mut u8) -> i32 {
        if out.is_null() || (ptr.is_null() && len > 0) {
            return -1;
        }
        let data = if len == 0 {
            &[][..]
        } else {
            core::slice::from_raw_parts(ptr, len)
        };
        let digest = sha512(data);
        core::ptr::copy_nonoverlapping(digest.as_ptr(), out, digest.len());
        0
    }

    /// Returns 0 on success, -1 bad arguments, -2 bad parameters,
    /// -3 out of memory, -4 Argon2 error.
    ///
    /// # Safety
    /// `pw` must be valid for `pw_len` bytes, `salt` for `salt_len`, `out` for 32.
    #[export_name = "argon2id_probe"]
    pub unsafe extern "C" fn ffi_argon2id_probe(
        pw: *const u8,
        pw_len: usize,
        salt: *const u8,
        salt_len: usize,
        m_kib: u32,
        t: u32,
        p: u32,
        out: *mut u8,
    ) -> i32 {
        if pw.is_null() || salt.is_null() || out.is_null() || pw_len > 1024 || salt_len > 64 {
            return -1;
        }
        let pw = core::slice::from_raw_parts(pw, pw_len);
        let salt = core::slice::from_raw_parts(salt, salt_len);
        let mut key = [0u8; 32];
        match argon2id(pw, salt, m_kib, t, p, &mut key) {
            Ok(()) => {
                core::ptr::copy_nonoverlapping(key.as_ptr(), out, key.len());
                0
            }
            Err(KdfError::Params) => -2,
            Err(KdfError::OutOfMemory) => -3,
            Err(KdfError::Argon2) => -4,
        }
    }

    #[export_name = "aead_selftest"]
    pub extern "C" fn ffi_aead_selftest() -> i32 {
        if aead_selftest() {
            1
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn aead_known_answer() {
        assert!(aead_selftest());
    }

    #[test]
    fn sha512_abc() {
        assert_eq!(
            hex(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    /// RFC 9106 section 5.3 (Argon2id). Exercises the pinned crate, since the
    /// vector needs the secret and associated-data inputs.
    #[test]
    fn argon2id_rfc9106() {
        let ctx = Argon2::new_with_secret(
            &[0x03; 8],
            Algorithm::Argon2id,
            Version::V0x13,
            argon2::ParamsBuilder::new()
                .m_cost(32)
                .t_cost(3)
                .p_cost(4)
                .output_len(32)
                .data(argon2::AssociatedData::new(&[0x04; 12]).unwrap())
                .build()
                .unwrap(),
        )
        .unwrap();
        let mut out = [0u8; 32];
        ctx.hash_password_into(&[0x01; 32], &[0x02; 16], &mut out)
            .unwrap();
        assert_eq!(
            hex(&out),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    #[test]
    fn argon2id_wrapper_matches_crate() {
        let mut a = [0u8; 32];
        argon2id(b"password", b"0123456789abcdef", 64, 3, 4, &mut a).unwrap();
        let mut b = [0u8; 32];
        Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(64, 3, 4, Some(32)).unwrap(),
        )
        .hash_password_into(b"password", b"0123456789abcdef", &mut b)
        .unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn argon2id_rejects_out_of_bounds() {
        let mut out = [0u8; 32];
        let salt = b"0123456789abcdef";
        assert_eq!(
            argon2id(b"x", salt, MAX_M_KIB + 1, 3, 4, &mut out),
            Err(KdfError::Params)
        );
        assert_eq!(
            argon2id(b"x", salt, 64, MAX_T + 1, 4, &mut out),
            Err(KdfError::Params)
        );
        assert_eq!(
            argon2id(b"x", salt, 64, 3, MAX_P + 1, &mut out),
            Err(KdfError::Params)
        );
        assert_eq!(
            argon2id(b"x", b"short", 64, 3, 4, &mut out),
            Err(KdfError::Argon2)
        );
    }
}
