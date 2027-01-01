//! Known-answer tests of the primitives as this crate links them. They do
//! not touch the vault format; they show that the pinned dependencies
//! compute the published test vectors.

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use sha2::{Digest, Sha512};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// McGrew & Viega, "The Galois/Counter Mode of Operation", test case 14.
#[test]
fn aes_256_gcm_test_case_14() {
    let cipher = Aes256Gcm::new_from_slice(&[0u8; 32]).unwrap();
    let nonce = Nonce::from_slice(&[0u8; 12]);

    let mut buf = [0u8; 16];
    let tag = cipher.encrypt_in_place_detached(nonce, b"", &mut buf).unwrap();
    assert_eq!(hex(&buf), "cea7403d4d606b6e074ec5d3baf39d18");
    assert_eq!(hex(&tag), "d0d1c8a799996bf0265b98b5d48ab919");

    let mut bad = tag;
    bad[0] ^= 1;
    let mut copy = buf;
    assert!(cipher.decrypt_in_place_detached(nonce, b"", &mut copy, &bad).is_err());

    cipher.decrypt_in_place_detached(nonce, b"", &mut buf, &tag).unwrap();
    assert_eq!(buf, [0u8; 16]);
}

/// FIPS 180-4 example, "abc".
#[test]
fn sha_512_abc() {
    assert_eq!(
        hex(&Sha512::digest(b"abc")),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
}
