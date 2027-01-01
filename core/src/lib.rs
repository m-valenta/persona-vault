//! vault-core: format v1 of the vault file, as specified in
//! docs/CRYPTO-SPEC.md.
//!
//! - `format`: header layout and parsing of untrusted bytes.
//! - `vault`: key derivation, sealing and opening.
//! - `kdf`: the Argon2id step, with memory that is reserved fallibly and wiped.
//!
//! The crate reads no files, has no network access and no source of
//! randomness: salts and the vault id are supplied by the caller.

pub mod format;
mod kdf;
pub mod vault;

/// Errors of the vault API. Wrong password, wrong secret key and a modified
/// file are deliberately indistinguishable: all are `AuthFailed`.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The file does not start with the vault magic.
    NotAVault,
    /// Unknown format version or crypto suite.
    UnsupportedVersion,
    /// Lengths, parameters or padding break the format rules.
    Malformed,
    /// The authentication tag did not verify.
    AuthFailed,
    /// The caller passed an argument the format cannot represent.
    Input,
    /// Memory for Argon2 or a buffer could not be allocated.
    OutOfMemory,
    /// A primitive failed in a way that should be impossible.
    Internal,
}
