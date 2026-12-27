# Personal Vault

Osobní experiment: malý, průhledný šifrovaný trezor bez backendu. **Není to auditovaný
správce hesel. Nepoužívat se skutečnými hesly.**

Formát trezoru a odvození klíčů popisuje [docs/CRYPTO-SPEC.md](docs/CRYPTO-SPEC.md),
závislosti [docs/SBOM.md](docs/SBOM.md), výsledky testů na zařízeních
[docs/TEST-MATRIX.md](docs/TEST-MATRIX.md).

## Stav: iterace 1 (transportní a výkonový test)

Zatím žádný trezor ani formát. Iterace 1 ověřuje na reálných zařízeních, že:

- jednosouborový bootstrap (HTML + JS + vložený WASM) se otevře z Data URI přes Zkratku,
- přísná CSP s hashi inline skriptu a stylu v Safari funguje,
- Argon2id, AES-256-GCM a SHA-512 v Rust/WASM běží s přijatelným časem a pamětí,
- dvoufázové zadání (AutoFill klíče, potom ruční heslo) funguje i s dynamicky vytvořeným formulářem,
- kopírování do schránky a zamykání při skrytí stránky se chovají použitelně.

Zvolená stavba:

- **Monolit.** WASM je vložený v bootstrapu; krypto jádro má desítky kB, takže oddělený
  soubor a JS implementace SHA-512 nejsou potřeba. Jeden artefakt, jeden hash.
- **Bez npm.** JS je psaný ručně, build je jeden Node skript bez závislostí.

## Build a testy

Potřeba: Rust (verze v `rust-toolchain.toml`, target `wasm32-unknown-unknown`), Node 22+.
Build běží offline z lokální cargo cache.

```bash
node scripts/build.mjs       # dist/vault-bootstrap.{html,txt}, vault-core.wasm, SHA512SUMS.txt
node --test scripts/test.mjs # kontrola artefaktů
cargo test -p vault-core     # známé testovací vektory
node scripts/vectors.mjs     # testovací vektory formátu proti referenční implementaci (OpenSSL)
node scripts/sbom.mjs        # docs/SBOM.md ze závislostí v Cargo.lock (offline)
node scripts/audit.mjs       # online: checksumy proti crates.io, yanked, známé zranitelnosti (OSV/RustSec)
```

`audit.mjs` spouštět po každé změně `Cargo.lock` a před každým releasem. Potvrzuje, že
připnuté crates jsou ty publikované a nemají známou zranitelnost; není to revize jejich kódu.

## Spuštění

- **iOS:** [platforms/ios/SHORTCUT.md](platforms/ios/SHORTCUT.md)
- **Linux:** `platforms/desktop/verify-open.sh dist/vault-bootstrap.html <sha512>`

## Co zkontrolovat na zařízení

| Test | Očekávání |
|---|---|
| Zkratka, správný soubor | Stránka se otevře offline, diagnostika samé OK |
| Zkratka, změněný bajt souboru | Upozornění, Safari se neotevře |
| Argon2id 16 / 32 / 64 MiB | Čas, „výsledek OK"; při nedostatku paměti chyba, ne pád stránky |
| AutoFill klíče | Vyplní se do pole Secret key; pole pro heslo v tu chvíli neexistuje |
| Master password | Safari nenabídne uložení |
| Kopírování | Která z metod skutečně vloží text do jiné aplikace |
| Přepnutí aplikace při odemčení | Po návratu „Zamčeno", v sekci 5 je záznam události |
| Import / export souboru | Shodný otisk po přenosu na druhé zařízení |

Testovací klíč ve formátu budoucího secret key: `openssl rand -base64 32`.
