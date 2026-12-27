# SBOM — vault-core (wasm32-unknown-unknown)

Generováno skriptem `scripts/sbom.mjs` z `Cargo.lock`, offline. Needitovat ručně.

- Toolchain: `rustc 1.101.0 (4fe83d837 2026-12-22)`
- Registr: crates.io (jediný zdroj; žádné git ani path závislosti mimo workspace)
- Sloupec „Cache" říká, zda archiv v lokální cargo cache odpovídá hashi z `Cargo.lock`.
  Je to kontrola shody s lockfilem, ne kontrola, že obsah crate je důvěryhodný.

## Crates zkompilované do WASM (26)

| Crate | Verze | Licence | Zdroj | SHA-256 archivu .crate (Cargo.lock) | Cache |
|---|---|---|---|---|---|
| aead | 0.5.2 | MIT OR Apache-2.0 | https://github.com/RustCrypto/traits | `d122413f284cf2d62fb1b7db97e02edb8cda96d769b16e443a4f6195e35662b0` | ok |
| aes | 0.8.4 | MIT OR Apache-2.0 | https://github.com/RustCrypto/block-ciphers | `b169f7a6d4742236a0a00c541b845991d0ac43e546831af1249753ab4c3aa3a0` | ok |
| aes-gcm | 0.10.3 | Apache-2.0 OR MIT | https://github.com/RustCrypto/AEADs | `831010a0f742e1209b3bcea8fab6a8e149051ba6099432c8cb2cc117dec3ead1` | ok |
| argon2 | 0.5.3 | MIT OR Apache-2.0 | https://github.com/RustCrypto/password-hashes/tree/master/argon2 | `3c3610892ee6e0cbce8ae2700349fcf8f98adb0dbfbee85aec3c9179d29cc072` | ok |
| base64ct | 1.6.0 | Apache-2.0 OR MIT | https://github.com/RustCrypto/formats/tree/master/base64ct | `8c3c1a368f70d6cf7302d78f8f7093da241fb8e8807c05cc9e51a125895a6d5b` | ok |
| blake2 | 0.10.6 | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes | `46502ad458c9a52b69d4d4d32775c788b7a1b85e8bc9d482d92250fc0e3f8efe` | ok |
| block-buffer | 0.10.4 | MIT OR Apache-2.0 | https://github.com/RustCrypto/utils | `3078c7629b62d3f0439517fa394996acacc5cbc91c5a20d8c658e77abd503a71` | ok |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 | https://github.com/rust-lang/cfg-if | `4e7648175b45a9a48536d676f68d918270699102aa8dab5496df06904c914600` | ok |
| cipher | 0.4.4 | MIT OR Apache-2.0 | https://github.com/RustCrypto/traits | `773f3b9af64447d2ce9850330c473515014aa235e6a783b02db81ff39e4a3dad` | ok |
| crypto-common | 0.1.7 | MIT OR Apache-2.0 | https://github.com/RustCrypto/traits | `78c8292055d1c1df0cce5d180393dc8cce0abec0a7102adb6c7b1eef6016d60a` | ok |
| ctr | 0.9.2 | MIT OR Apache-2.0 | https://github.com/RustCrypto/block-modes | `0369ee1ad671834580515889b80f2ea915f23b8be8d0daa4bbaf2ac5c7590835` | ok |
| digest | 0.10.7 | MIT OR Apache-2.0 | https://github.com/RustCrypto/traits | `9ed9a281f7bc9b7576e61468ba615a66a5c8cfdff42420a70aa82701a3b1e292` | ok |
| generic-array | 0.14.7 | MIT | https://github.com/fizyk20/generic-array | `85649ca51fd72272d7821adaf274ad91c288277713d9c18820d8499a7ff69e9a` | ok |
| ghash | 0.5.1 | Apache-2.0 OR MIT | https://github.com/RustCrypto/universal-hashes | `f0d8a4362ccb29cb0b265253fb0a2728f592895ee6854fd9bc13f2ffda266ff1` | ok |
| hkdf | 0.12.4 | MIT OR Apache-2.0 | https://github.com/RustCrypto/KDFs/ | `7b5f8eb2ad728638ea2c7d47a21db23b7b58a72ed6a38256b8a1849f15fbbdf7` | ok |
| hmac | 0.12.1 | MIT OR Apache-2.0 | https://github.com/RustCrypto/MACs | `6c49c37c09c17a53d937dfbb742eb3a961d65a994e6bcdcf37e7399d0cc8ab5e` | ok |
| inout | 0.1.4 | MIT OR Apache-2.0 | https://github.com/RustCrypto/utils | `879f10e63c20629ecabbb64a8010319738c66a5cd0c29b02d63d272b03751d01` | ok |
| opaque-debug | 0.3.1 | MIT OR Apache-2.0 | https://github.com/RustCrypto/utils | `c08d65885ee38876c4f86fa503fb49d7b507c2b62552df7c70b2fce627e06381` | ok |
| password-hash | 0.5.0 | MIT OR Apache-2.0 | https://github.com/RustCrypto/traits/tree/master/password-hash | `346f04948ba92c43e8469c1ee6736c7563d71012b17d40745260fe106aac2166` | ok |
| polyval | 0.6.2 | Apache-2.0 OR MIT | https://github.com/RustCrypto/universal-hashes | `9d1fe60d06143b2430aa532c94cfe9e29783047f06c0d7fd359a9a51b729fa25` | ok |
| rand_core | 0.6.4 | MIT OR Apache-2.0 | https://github.com/rust-random/rand | `ec0be4795e2f6a28069bec0b5ff3e2ac9bafc99e6a9a7dc3547996c5c816922c` | ok |
| sha2 | 0.10.9 | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes | `a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283` | ok |
| subtle | 2.6.1 | BSD-3-Clause | https://github.com/dalek-cryptography/subtle | `13c2bddecc57b384dee18652358fb23172facb8a2c51ccc10d74c157bdea3292` | ok |
| typenum | 1.20.1 | MIT OR Apache-2.0 | https://github.com/paholg/typenum | `b6f5e870be6c3b371b77fe0ee0bafb859fa4964b4404c27de1d380043c4dda20` | ok |
| universal-hash | 0.5.1 | MIT OR Apache-2.0 | https://github.com/RustCrypto/traits | `fc1de2c688dc15305988b563c3854064043356019f97a4b46276fe734c4f07ea` | ok |
| zeroize | 1.9.1 | Apache-2.0 OR MIT | https://github.com/RustCrypto/utils | `e13084392c5e4bc371903e2935a5eaeed24905a7511356b883835e18a78f6879` | ok |

## Crates použité jen při buildu (1)

Spouštějí se na vývojovém stroji jako build skripty, do WASM se nelinkují.

| Crate | Verze | Licence | Zdroj | SHA-256 archivu .crate (Cargo.lock) | Cache |
|---|---|---|---|---|---|
| version_check | 0.9.5 | MIT/Apache-2.0 | https://github.com/SergioBenitez/version_check | `0b928f33d975fc6ad9f86c8f283853ad26bdd5b10b7f1542aa2fa15e2289105a` | ok |
