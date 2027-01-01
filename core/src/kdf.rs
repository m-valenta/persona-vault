//! The Argon2id step. Kept apart from `vault` because it is the only place
//! that allocates a large amount of memory.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroize;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KdfError {
    /// Argon2 does not accept this combination of parameters.
    Params,
    /// The memory for Argon2 could not be allocated.
    OutOfMemory,
    /// Argon2 itself rejected the input.
    Argon2,
}


/// Argon2id v1.3 with a 32-byte output. The caller has already bounded the
/// parameters. Memory is reserved fallibly, so a device that cannot provide
/// it gets an error instead of an abort.
pub(crate) fn argon2id(
    password: &[u8],
    salt: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
    out: &mut [u8; 32],
) -> Result<(), KdfError> {
    let params = Params::new(m_kib, t, p, Some(out.len())).map_err(|_| KdfError::Params)?;
    let blocks = params.block_count();
    let mut memory: Vec<Block> = Vec::new();
    memory
        .try_reserve_exact(blocks)
        .map_err(|_| KdfError::OutOfMemory)?;
    memory.resize(blocks, Block::default());
    let result = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password, salt, out, &mut memory)
        .map_err(|_| KdfError::Argon2);
    // The working memory is derived from the password. A plain overwrite
    // just before the buffer is freed could be optimised away; this cannot.
    memory.zeroize();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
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
    fn rejects_what_argon2_rejects() {
        let mut out = [0u8; 32];
        assert_eq!(
            argon2id(b"x", b"0123456789abcdef", 64, 0, 4, &mut out),
            Err(KdfError::Params)
        );
        assert_eq!(
            argon2id(b"x", b"short", 64, 3, 4, &mut out),
            Err(KdfError::Argon2)
        );
    }
}
