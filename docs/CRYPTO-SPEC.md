# Krypto specifikace — formát trezoru v1

Popisuje formát souboru trezoru a odvození klíčů. Slova MUSÍ a NESMÍ označují závazná
pravidla pro klienta.

Nepokrývá: distribuci a integritu klienta (viz `platforms/ios/SHORTCUT.md`), uživatelské
rozhraní, synchronizaci.

## 1. Cíle a co formát nezaručuje

Zaručuje, za předpokladu bezpečných primitiv a nekompromitovaného klienta:

- Důvěrnost a integritu obsahu vůči komukoli, kdo nemá **obě** tajemství.
- Kdo má soubor a master password, ale ne secret key, nezíská nic (256 bitů entropie).
- Kdo má soubor a secret key, musí hádat master password přes Argon2id.
- Jakákoli změna souboru (hlavička i data) se pozná při otevření.

Nezaručuje:

- **Rollback.** Starší platná verze souboru se otevře. Uživatel vidí číslo revize a čas uložení.
- **Dostupnost.** Smazání nebo poškození souboru řeší jen zálohy.
- **Skrytí velikosti** přesněji než na 1 KiB (viz 5.2).
- **Ochranu před kompromitovaným klientem, prohlížečem nebo systémem.**

## 2. Vstupy

| Vstup | Tvar | Poznámka |
|---|---|---|
| Master password | 1 až 1024 bajtů | UTF-8 po normalizaci NFC, viz níže |
| Secret key | přesně 32 bajtů | Uživateli se předává jako kanonický Base64, 44 znaků |
| Náhodná data | z CSPRNG | `crypto.getRandomValues` v prohlížeči, `getrandom` v CLI |

Heslo klient MUSÍ před převodem na bajty normalizovat do tvaru NFC (Unicode Normalization
Form C), aby stejné heslo dalo stejné bajty na každém zařízení. Normalizaci provádí
platformní vrstva (v prohlížeči `String.prototype.normalize('NFC')`), jádro dostává už
hotové bajty. Délka se počítá po normalizaci.

Klient MUSÍ odmítnout secret key, který není kanonický Base64 dekódovatelný na přesně 32 B.
Selže-li zdroj náhodných dat, klient MUSÍ operaci ukončit. Náhradní zdroj neexistuje.

## 3. Primitiva

| Účel | Primitivum | Parametry |
|---|---|---|
| Odvození z hesla | Argon2id v1.3 (RFC 9106) | viz 4.1 |
| Kombinace a odvození klíčů | HKDF-SHA-512 (RFC 5869) | |
| Šifrování s autentizací | AES-256-GCM (NIST SP 800-38D) | nonce 96 bitů, tag 128 bitů |

Identifikátor sady `suite = 0x01` označuje přesně tuto trojici. Vrstva DEK (zabalený klíč
dat) ve verzi 1 není: soubor se šifruje vždy celý a změna hesla je běžné uložení.

## 4. Odvození klíčů

```text
A        = Argon2id(password, salt = kdf_salt, m, t, p, výstup 32 B)
master   = HKDF-Extract(salt = "personal-vault/v1/master", IKM = A || secret_key)
okm      = HKDF-Expand(master, info = "personal-vault/v1/snapshot" || snapshot_salt, L = 44)
file_key = okm[0..32]
nonce    = okm[32..44]
```

- `A` i `secret_key` mají pevnou délku 32 B, takže jejich zřetězení je jednoznačné.
- Řetězce v uvozovkách jsou ASCII bez ukončovací nuly.
- `master` (64 B) je jediná hodnota, kterou klient drží v paměti po dobu odemčení. Heslo,
  `A` a `secret_key` MUSÍ po odvození přepsat.
- `snapshot_salt` je 32 náhodných bajtů, nových při **každém** uložení. Každá verze souboru
  má proto vlastní `file_key` i `nonce` a dvojice klíč/nonce se neopakuje.

### 4.1 Parametry Argon2id

| Parametr | Výchozí při zápisu | Přijímaný rozsah při čtení |
|---|---|---|
| `m` (KiB) | 65536 (64 MiB) | 32768 až 262144 |
| `t` | 9 | 2 až 16 |
| `p` | 4 | 1 až 16 |

Klient MUSÍ rozsah zkontrolovat **před** alokací paměti a hodnoty mimo něj odmítnout.
Klient NESMÍ při nedostatku paměti sám zvolit slabší parametry.

Paměť odpovídá druhé doporučené volbě RFC 9106; počet průchodů je oproti ní trojnásobný.
Parametry jsou uložené v souboru, takže je lze zpřísnit pouhým uložením beze změny formátu.

`kdf_salt` je 16 náhodných bajtů. Mění se při změně hesla nebo secret key; při běžném
uložení zůstává, aby se Argon2id nemusel počítat znovu a heslo nemuselo zůstat v paměti.

## 5. Formát souboru

Všechna čísla jsou bez znaménka, big-endian. Soubor má přesně `96 + ciphertext_len + 16` bajtů.

| Offset | Délka | Pole | Hodnota |
|---:|---:|---|---|
| 0 | 4 | `magic` | ASCII `PVLT` |
| 4 | 1 | `format_version` | `0x01` |
| 5 | 1 | `suite` | `0x01` |
| 6 | 2 | `reserved` | `0x0000` |
| 8 | 16 | `vault_id` | náhodné, stálé po celou dobu života trezoru |
| 24 | 8 | `revision` | 1 při vytvoření, +1 při každém uložení |
| 32 | 4 | `argon_m_kib` | |
| 36 | 4 | `argon_t` | |
| 40 | 4 | `argon_p` | |
| 44 | 16 | `kdf_salt` | |
| 60 | 32 | `snapshot_salt` | |
| 92 | 4 | `ciphertext_len` | 1024 až 16 777 216, násobek 1024 |
| 96 | n | `ciphertext` | |
| 96+n | 16 | `tag` | |

### 5.1 Šifrování

```text
(ciphertext, tag) = AES-256-GCM-Encrypt(key = file_key, nonce = nonce,
                                        AAD = bajty 0..96 souboru, plaintext = payload)
```

Celá hlavička je AAD. Změna kteréhokoli pole včetně verze, parametrů a revize způsobí
selhání ověření.

### 5.2 Payload

```text
payload = json_len (4 B, big-endian) || json || nulové bajty do násobku 1024
```

- `json` je UTF-8, obsah definuje aplikační vrstva (seznam položek, čas uložení).
  Jádro ho neinterpretuje.
- Po dešifrování klient MUSÍ ověřit, že `json_len` se vejde do payloadu a že všechny
  výplňové bajty jsou nulové.
- Výplň skrývá přesnou velikost; je vidět jen počet započatých kibibajtů.

## 6. Postup čtení

Pořadí je závazné. Při první chybě klient končí a nic dalšího nezpracovává.

1. Délka souboru je aspoň `96 + 1024 + 16` a nejvýše `96 + 16 777 216 + 16`, jinak chyba
   **poškozený soubor**.
2. `magic` souhlasí, jinak chyba **není trezor**.
3. `format_version` a `suite` jsou `0x01`, jinak chyba **nepodporovaná verze**.
4. `reserved` je nula, `revision` je aspoň 1, parametry Argon2id jsou v rozsahu,
   `ciphertext_len` splňuje podmínky
   a souhlasí s délkou souboru, jinak chyba **poškozený soubor**.
5. Odvodit klíče podle kapitoly 4.
6. Ověřit tag a dešifrovat. Při neshodě chyba **nelze odemknout**. Klient NESMÍ rozlišovat
   špatné heslo, špatný secret key a pozměněný soubor, a NESMÍ zpřístupnit žádný plaintext.
7. Ověřit strukturu payloadu podle 5.2, jinak chyba **poškozený soubor**.

## 7. Postup zápisu

1. `revision` = revize otevřeného souboru + 1. Hodnotu `2^64 − 1` nelze překročit.
2. Vygenerovat nový `snapshot_salt`. Při změně hesla nebo secret key také nový `kdf_salt`
   a znovu spočítat Argon2id.
3. Sestavit hlavičku, odvodit `file_key` a `nonce`, zašifrovat.
4. Soubor uložit jako novou kopii vedle předchozí, ne přes ni.

Zápis sám výsledek zpětně nečte. Uživatel BY MĚL novou kopii otevřít dřív, než předchozí
smaže: tím ověří heslo, uložení i přenos souboru najednou.

Změna hesla nezneplatní starší kopie souboru: ty se dál otevřou původními tajemstvími.

## 8. Zacházení s tajemstvími v paměti

- Přepsat po použití: heslo, `A`, `secret_key`, `okm`, `file_key`, plaintext po zamčení.
- Po dobu odemčení držet jen `master` a právě zobrazovaná data.
- Přepisování je snaha, ne záruka: kopie v JS řetězcích a v paměti prohlížeče jádro neovlivní.

## 9. Požadavky na implementaci primitiv

- AES a GHASH MUSÍ být implementovány bez tabulek a větvení závislých na tajných datech
  (hardwarové instrukce, nebo bitslicing v softwaru).
- Porovnání tagu MUSÍ běžet v konstantním čase.
- Primitiva se NESMÍ implementovat vlastním kódem projektu; používají se zavedené knihovny.

## 10. Testovací vektory

Shodu implementace s touto specifikací prokazují vektory v `tests/vectors/`. Každý vektor
MUSÍ být ověřen i druhou implementací postavenou na jiných knihovnách. Sada pokrývá:

- odvození `master`, `file_key` a `nonce` z pevných vstupů,
- celý soubor pro pevné heslo, secret key, salty a payload,
- odmítnutí: změněný bajt v každém poli hlavičky, v ciphertextu a v tagu; špatné heslo;
  špatný secret key; zkrácený a prodloužený soubor; parametry mimo rozsah; nenulová výplň.
