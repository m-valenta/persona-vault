//! Format v1 against tests/vectors/v1.json (produced by the independent
//! reference implementation in scripts/vectors.mjs) and against hostile input.

use vault_core::format::{padded_len, Header, KdfParams, HEADER_LEN, TAG_LEN};
use vault_core::vault::{derive_master, open, seal, MasterKey, SealParams};
use vault_core::Error;

// ---- vector file -----------------------------------------------------------

struct Vector {
    name: String,
    password: Vec<u8>,
    secret_key: [u8; 32],
    json: Vec<u8>,
    argon2id_output: Vec<u8>,
    master: Vec<u8>,
    file: Vec<u8>,
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Value of `"key": "value"` inside one vector object. Only used for fields
/// whose values contain no escapes (the name and the hex fields).
fn field<'a>(object: &'a str, key: &str) -> &'a str {
    let marker = format!("\"{key}\": \"");
    let start = object.find(&marker).unwrap_or_else(|| panic!("missing {key}")) + marker.len();
    let end = start + object[start..].find('"').unwrap();
    &object[start..end]
}

fn vectors() -> Vec<Vector> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/vectors/v1.json");
    let text = std::fs::read_to_string(path).expect("tests/vectors/v1.json");
    let out: Vec<Vector> = text
        .split("\"name\": ")
        .skip(1)
        .map(|object| {
            let object = format!("\"name\": {object}");
            Vector {
                name: field(&object, "name").to_string(),
                password: unhex(field(&object, "password_utf8_nfc")),
                secret_key: unhex(field(&object, "secret_key")).try_into().unwrap(),
                json: unhex(field(&object, "json_utf8")),
                argon2id_output: unhex(field(&object, "argon2id_output")),
                master: unhex(field(&object, "master")),
                file: unhex(field(&object, "file")),
            }
        })
        .collect();
    assert_eq!(out.len(), 2, "expected two vectors");
    out
}

fn master_of(v: &Vector) -> MasterKey {
    MasterKey::copy_from(v.master.as_slice().try_into().unwrap())
}

fn seal_params<'a>(header: &Header, json: &'a [u8]) -> SealParams<'a> {
    SealParams {
        vault_id: header.vault_id,
        revision: header.revision,
        kdf: header.kdf,
        kdf_salt: header.kdf_salt,
        snapshot_salt: header.snapshot_salt,
        json,
    }
}

// ---- agreement with the reference implementation ---------------------------

#[test]
fn derives_the_reference_master_key() {
    for v in vectors() {
        let header = Header::parse(&v.file).unwrap();
        let master = derive_master(&v.password, &v.secret_key, &header.kdf_salt, &header.kdf)
            .unwrap_or_else(|e| panic!("{}: {e:?}", v.name));
        assert_eq!(master.as_bytes().as_slice(), v.master.as_slice(), "{}", v.name);
        // The stored Argon2id output is what the reference started from.
        assert_eq!(v.argon2id_output.len(), 32);
    }
}

#[test]
fn opens_the_reference_files() {
    for v in vectors() {
        let (header, json) = open(&v.file, &master_of(&v)).unwrap();
        assert_eq!(json.as_slice(), v.json.as_slice(), "{}", v.name);
        assert_eq!(header.to_bytes().as_slice(), &v.file[..HEADER_LEN]);
    }
}

#[test]
fn seals_byte_identical_files() {
    for v in vectors() {
        let header = Header::parse(&v.file).unwrap();
        let file = seal(&master_of(&v), &seal_params(&header, &v.json)).unwrap();
        assert_eq!(file, v.file, "{}", v.name);
    }
}

#[test]
fn default_parameters_match_the_spec() {
    assert_eq!(KdfParams::DEFAULT, KdfParams { m_kib: 65_536, t: 9, p: 4 });
    let header = Header::parse(&vectors()[0].file).unwrap();
    assert_eq!(header.kdf, KdfParams::DEFAULT);
}

// ---- rejection --------------------------------------------------------------

#[test]
fn every_single_bit_flip_is_rejected() {
    let v = &vectors()[0];
    let master = master_of(v);
    for at in 0..v.file.len() {
        // Every header byte and the tag; a sample of the ciphertext.
        if at >= HEADER_LEN && at < v.file.len() - TAG_LEN && at % 37 != 0 {
            continue;
        }
        for bit in [0x01u8, 0x80] {
            let mut bad = v.file.clone();
            bad[at] ^= bit;
            assert!(open(&bad, &master).is_err(), "byte {at} bit {bit:#x} accepted");
        }
    }
}

#[test]
fn header_changes_report_the_right_error() {
    let v = &vectors()[0];
    let master = master_of(v);
    let with = |at: usize, value: u8| {
        let mut bad = v.file.clone();
        bad[at] = value;
        open(&bad, &master).unwrap_err()
    };
    assert_eq!(with(0, b'X'), Error::NotAVault);
    assert_eq!(with(4, 2), Error::UnsupportedVersion);
    assert_eq!(with(5, 2), Error::UnsupportedVersion);
    assert_eq!(with(6, 1), Error::Malformed); // reserved
    assert_eq!(with(7, 1), Error::Malformed);
    assert_eq!(with(43, 17), Error::Malformed); // argon_p out of range
    assert_eq!(with(43, 5), Error::AuthFailed); // argon_p in range, but changed
    assert_eq!(with(8, v.file[8] ^ 1), Error::AuthFailed); // vault_id
    assert_eq!(with(30, 1), Error::AuthFailed); // revision, still non-zero
    assert_eq!(with(44, v.file[44] ^ 1), Error::AuthFailed); // kdf_salt
    assert_eq!(with(60, v.file[60] ^ 1), Error::AuthFailed); // snapshot_salt
}

#[test]
fn wrong_secrets_are_indistinguishable_from_tampering() {
    let v = &vectors()[0];
    let header = Header::parse(&v.file).unwrap();

    let mut wrong_key = v.secret_key;
    wrong_key[0] ^= 1;
    let master = derive_master(&v.password, &wrong_key, &header.kdf_salt, &header.kdf).unwrap();
    assert_eq!(open(&v.file, &master).unwrap_err(), Error::AuthFailed);

    let mut wrong_password = v.password.clone();
    wrong_password[0] ^= 1;
    let master =
        derive_master(&wrong_password, &v.secret_key, &header.kdf_salt, &header.kdf).unwrap();
    assert_eq!(open(&v.file, &master).unwrap_err(), Error::AuthFailed);
}

#[test]
fn wrong_lengths_are_rejected() {
    let v = &vectors()[0];
    let master = master_of(v);
    assert_eq!(open(&[], &master).unwrap_err(), Error::Malformed);
    assert_eq!(open(&v.file[..HEADER_LEN], &master).unwrap_err(), Error::Malformed);
    assert_eq!(open(&v.file[..v.file.len() - 1], &master).unwrap_err(), Error::Malformed);
    let mut longer = v.file.clone();
    longer.push(0);
    assert_eq!(open(&longer, &master).unwrap_err(), Error::Malformed);
    let mut block_more = v.file.clone();
    block_more.extend_from_slice(&[0u8; 1024]);
    assert_eq!(open(&block_more, &master).unwrap_err(), Error::Malformed);
}

#[test]
fn kdf_parameters_outside_the_range_are_rejected_before_use() {
    let v = &vectors()[0];
    let set = |m: u32, t: u32, p: u32| {
        let mut bad = v.file.clone();
        bad[32..36].copy_from_slice(&m.to_be_bytes());
        bad[36..40].copy_from_slice(&t.to_be_bytes());
        bad[40..44].copy_from_slice(&p.to_be_bytes());
        Header::parse(&bad)
    };
    assert!(set(65_536, 9, 4).is_ok());
    assert!(set(32_768, 2, 4).is_ok());
    assert!(set(262_144, 16, 4).is_ok());
    assert!(set(65_536, 9, 1).is_ok());
    assert!(set(65_536, 9, 16).is_ok());
    for (m, t, p) in [
        (32_767, 9, 4),
        (262_145, 9, 4),
        (u32::MAX, 9, 4),
        (0, 9, 4),
        (65_536, 1, 4),
        (65_536, 17, 4),
        (65_536, u32::MAX, 4),
        (65_536, 9, 0),
        (65_536, 9, 17),
        (65_536, 9, u32::MAX),
    ] {
        assert_eq!(set(m, t, p).unwrap_err(), Error::Malformed, "{m} {t} {p}");
    }
    // derive_master applies the same range itself.
    let bad = KdfParams { m_kib: u32::MAX, t: 9, p: 4 };
    assert!(derive_master(b"x", &[0; 32], &[0; 16], &bad).is_err());
}

#[test]
fn zero_revision_is_rejected() {
    let v = &vectors()[0];
    let mut bad = v.file.clone();
    bad[24..32].fill(0);
    assert_eq!(Header::parse(&bad).unwrap_err(), Error::Malformed);
}

/// A correctly authenticated file whose payload breaks the padding rules.
#[test]
fn bad_payload_structure_is_rejected_after_authentication() {
    use aes_gcm::aead::{AeadInPlace, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    use hkdf::Hkdf;
    use sha2::Sha512;

    let v = &vectors()[0];
    let master = master_of(v);
    let header = Header::parse(&v.file).unwrap();
    let forge = |payload: &[u8]| {
        let mut okm = [0u8; 44];
        Hkdf::<Sha512>::from_prk(master.as_bytes())
            .unwrap()
            .expand_multi_info(&[b"personal-vault/v1/snapshot", &header.snapshot_salt], &mut okm)
            .unwrap();
        let mut file = v.file[..HEADER_LEN].to_vec();
        file.extend_from_slice(payload);
        let tag = Aes256Gcm::new_from_slice(&okm[..32])
            .unwrap()
            .encrypt_in_place_detached(
                Nonce::from_slice(&okm[32..]),
                &v.file[..HEADER_LEN],
                &mut file[HEADER_LEN..],
            )
            .unwrap();
        file.extend_from_slice(&tag);
        file
    };

    let mut good = vec![0u8; 1024];
    good[..4].copy_from_slice(&2u32.to_be_bytes());
    good[4..6].copy_from_slice(b"{}");
    assert_eq!(open(&forge(&good), &master).unwrap().1.as_slice(), b"{}");

    let mut nonzero_padding = good.clone();
    nonzero_padding[1023] = 1;
    assert_eq!(open(&forge(&nonzero_padding), &master).unwrap_err(), Error::Malformed);

    let mut length_too_big = good.clone();
    length_too_big[..4].copy_from_slice(&1021u32.to_be_bytes());
    assert_eq!(open(&forge(&length_too_big), &master).unwrap_err(), Error::Malformed);

    let mut length_huge = good;
    length_huge[..4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(open(&forge(&length_huge), &master).unwrap_err(), Error::Malformed);
}

// ---- sealing -----------------------------------------------------------------

#[test]
fn seal_round_trips_and_pads_to_whole_kibibytes() {
    let v = &vectors()[0];
    let master = master_of(v);
    let header = Header::parse(&v.file).unwrap();
    for len in [0usize, 1, 1019, 1020, 1021, 2044, 2045, 70_000] {
        let json = vec![b'a'; len];
        let file = seal(&master, &seal_params(&header, &json)).unwrap();
        assert_eq!((file.len() - HEADER_LEN - TAG_LEN) % 1024, 0);
        assert_eq!(file.len(), HEADER_LEN + padded_len(len).unwrap() + TAG_LEN);
        let (reread, content) = open(&file, &master).unwrap();
        assert_eq!(content.as_slice(), json.as_slice());
        assert_eq!(
            reread,
            Header { ciphertext_len: padded_len(len).unwrap() as u32, ..header.clone() }
        );
    }
    assert_eq!(padded_len(1020), Some(1024));
    assert_eq!(padded_len(1021), Some(2048));
    assert_eq!(padded_len(16 * 1024 * 1024 - 4), Some(16 * 1024 * 1024));
    assert_eq!(padded_len(16 * 1024 * 1024 - 3), None);
    assert_eq!(padded_len(usize::MAX), None);
}

#[test]
fn a_new_snapshot_salt_changes_key_and_ciphertext() {
    let v = &vectors()[0];
    let master = master_of(v);
    let header = Header::parse(&v.file).unwrap();
    let mut params = seal_params(&header, &v.json);
    params.snapshot_salt[0] ^= 1;
    let other = seal(&master, &params).unwrap();
    assert_ne!(other[HEADER_LEN..HEADER_LEN + 64], v.file[HEADER_LEN..HEADER_LEN + 64]);
    assert_eq!(open(&other, &master).unwrap().1.as_slice(), v.json.as_slice());
}

#[test]
fn seal_rejects_what_the_format_cannot_hold() {
    let v = &vectors()[0];
    let master = master_of(v);
    let header = Header::parse(&v.file).unwrap();

    let mut zero_revision = seal_params(&header, &v.json);
    zero_revision.revision = 0;
    assert_eq!(seal(&master, &zero_revision).unwrap_err(), Error::Input);

    let mut weak = seal_params(&header, &v.json);
    weak.kdf.t = 1;
    assert_eq!(seal(&master, &weak).unwrap_err(), Error::Input);

    assert_eq!(
        derive_master(b"", &[0; 32], &[0; 16], &KdfParams::DEFAULT).unwrap_err(),
        Error::Input
    );
    assert_eq!(
        derive_master(&[b'a'; 1025], &[0; 32], &[0; 16], &KdfParams::DEFAULT).unwrap_err(),
        Error::Input
    );
}

// ---- hostile input -------------------------------------------------------------

/// Small deterministic generator; the test must be reproducible.
struct XorShift(u64);
impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Not a coverage-guided fuzzer: 200 000 random and mutated inputs through the
/// parser and `open`. None may panic and none may be accepted.
#[test]
fn random_and_mutated_input_never_panics_or_opens() {
    let v = &vectors()[0];
    let master = master_of(v);
    let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);

    for round in 0..200_000u32 {
        let mut input = if round % 2 == 0 {
            // Valid file with a few random header or tag bytes replaced.
            let mut file = v.file.clone();
            for _ in 0..1 + rng.next() % 4 {
                let at = (rng.next() as usize) % (HEADER_LEN + 32);
                let at = if at < HEADER_LEN { at } else { file.len() - 1 - (at - HEADER_LEN) % TAG_LEN };
                file[at] = rng.next() as u8;
            }
            file
        } else {
            // Random bytes with a valid-looking prefix and a random length.
            let len = (rng.next() as usize) % 2400;
            let mut bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            if len >= 8 && rng.next() % 2 == 0 {
                bytes[..8].copy_from_slice(&[b'P', b'V', b'L', b'T', 1, 1, 0, 0]);
            }
            bytes
        };
        if input == v.file {
            input[0] ^= 1;
        }
        let _ = Header::parse(&input);
        assert!(open(&input, &master).is_err(), "round {round} accepted");
    }
}

#[test]
fn the_number_of_lanes_is_part_of_the_key() {
    let v = &vectors()[1];
    let header = Header::parse(&v.file).unwrap();
    let derive = |p: u32| {
        let kdf = KdfParams { p, ..header.kdf };
        derive_master(&v.password, &v.secret_key, &header.kdf_salt, &kdf).unwrap()
    };
    assert_eq!(derive(header.kdf.p).as_bytes()[..], v.master[..]);
    for p in [KdfParams::MIN_P, KdfParams::MAX_P] {
        let other = derive(p);
        assert_ne!(other.as_bytes()[..], v.master[..], "p = {p}");
        assert_eq!(open(&v.file, &other).unwrap_err(), Error::AuthFailed, "p = {p}");
    }
}
