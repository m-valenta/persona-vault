# Personal Vault — architektura, výsledky PoC a zadání pro implementaci

**Datum:** 2026-12-18  
**Stav:** Iterace 0 převážně ověřena na fyzickém iPhonu; iterace 1 připravena k implementaci.  
**Charakter:** Osobní open-source experiment, nikoli dosud auditovaný správce hesel.

> Tento dokument je předávací zadání pro lokální vývojovou session. Zachycuje rozhodnutí z návrhové diskuse, výsledky reálných testů a otevřené otázky. Nevytváří závaznou kryptografickou specifikaci tam, kde ještě nebyla nezávisle posouzena. Nepracovat se skutečnými hesly, dokud není splněna bezpečnostní brána.

## 1. Motivace a cíl

Původní potřeba: bezpečně uchovávat osobní hesla a mít k nim přístup z iPhonu, Windows a Linuxu, včetně obnovy po ztrátě telefonu. Běžné cloudové správce hesel vyžadují důvěru v jejich klienty, aktualizační řetězce a deklarované bezpečnostní vlastnosti. Firemní Vaultwarden za NetBird VPN přidává zbytečné provozní a organizační závislosti.

Cílem je malý, transparentní a přenositelný trezor s důrazem na kontrolu uživatele:

- žádný aplikační backend ani vlastní identity provider;
- data tvoří samostatný šifrovaný soubor uložitelný prakticky kdekoliv (OneDrive, NAS, USB, jiné úložiště);
- veřejný zdrojový kód, lokálně sestavitelný a ověřitelný klient;
- explicitní instalace aktualizací, žádné dynamické stahování spustitelného kódu za běhu;
- oddělená tajemství: silné hlavní heslo a náhodný 256bitový klíč;
- offline odemykání;
- minimum funkcí, bezpečnostně kritických závislostí a důvěryhodného kódu;
- Rust jako dlouhodobě sdílené jádro pro WASM, CLI a případný budoucí nativní Swift klient;
- první verze na iOS bez Macu, App Store, TestFlight, vývojářského účtu a vlastního serveru.

Princip: **cloud je nedůvěryhodné úložiště šifrovaných dat; GitHub je nedůvěryhodný distribuční kanál; důvěra vzniká až nezávislým schválením konkrétního kódu.** Bezpečnost nesmí záviset na utajení implementace.

### Vědomé non-goals

V prvním MVP neřešit sdílení trezorů mezi uživateli, týmové role, SSO, webový login, vlastní sync server, správu TOTP, passkeys, browser extension, automatický autofill hesel z trezoru do jiných aplikací, přílohy ani nativní aplikace. Autofill zde znamená pouze *vstup druhého tajemství do našeho klienta*, nikoli systémovou integraci našeho trezoru jako poskytovatele hesel.

## 2. Cílová architektura

```mermaid
flowchart TD
    G["GitHub Releases / lokální build"] --> B["vault-bootstrap.txt"]
    G --> W["vault-core.wasm"]
    U["Uživatel: nezávisle schválený SHA-512"] --> S["Apple Zkratka / desktop launcher"]
    B --> S
    S -->|"Hash OK, stejný obsah"| H["Lokální HTML + JS v Safari / prohlížeči"]
    W -->|"Ruční výběr binárního souboru"| H
    H -->|"SHA-512 OK, stejný buffer"| R["Rust / WASM instance"]
    P["Apple Passwords / desktop password manager"] -->|"Secret key, 32 B"| H
    M["Master password — ruční zadání"] --> H
    C["OneDrive / lokální Files / jiný storage"] -->|"Import ciphertext"| H
    H -->|"Předání dat a tajemství"| R
    R -->|"Výstup ciphertext"| H
    H -->|"Ruční export"| C
```

| Komponenta | Úloha | Důvěra |
|---|---|---|
| Apple Shortcut | Lokální launcher, kontrola integrity bootstrapu | Ruční audit uživatelem, iOS |
| HTML/JS bootstrap | UI, lokální import/export, SHA-512 modulu, předání dat WASM | Ověřený konkrétní artefakt |
| Rust/WASM | Kryptografie, formát, práce s citlivými daty | Auditovaný/přezkoumaný kód a závislosti |
| Apple Passwords / Chrome nebo jiný správce | Úschova náhodného druhého tajemství | Důvěra v systém/správce a jeho nastavení synchronizace |
| Master password | Druhé nezávislé vstupní tajemství | Nikde automaticky neukládat |
| OneDrive | Přenos a uložení ciphertextu | Nedůvěryhodný pro důvěrnost i integritu |
| GitHub | Zdroje, release artefakty, dokumentace | Nedůvěryhodný bez nezávislé kontroly |

Na desktopu použít stejný HTML/JS + WASM; lokální HTML se může otevřít přes file:// po ověření hashe. Nepoužívat bez kontroly živou GitHub Pages jako aplikaci pro zadávání skutečných tajemství. Způsob desktopového launcheru a přesný průchod AutoFill jsou ještě k ověření. CLI může vzniknout později jako alternativa.

## 3. Co jsme ověřili v iteraci 0

Testováno uživatelem během diskuse na jeho fyzickém iPhonu. Jedná se o pozorování na dané kombinaci iOS/Safari, nikoliv garanci všech verzí. Nebyl použit žádný reálný trezor.

| Oblast | Stav | Poznámka |
|---|---|---|
| Načtení lokálního textového souboru Zkratkou | OK | Přípona .txt funguje; .uri se při převodu chovala jako neznámý typ a vracela název souboru |
| Otevření Data URI v Safari | OK | URI připravit už při buildu, nikoli skládat ve Zkratce |
| Běh JavaScriptu | OK | Lokální dokument |
| Běh WASM | OK | Testovací funkce add(20,22) = 42 |
| crypto.getRandomValues | OK | Dostupný zdroj náhodnosti |
| Secure context / crypto.subtle | Nedostupné | Očekávané chování data: originu; nepoužívat SubtleCrypto jako nutnou závislost |
| Import souboru | OK | Testovací soubor 16 B |
| Export | OK | Safari ukládá do Stažených |
| Apple Passwords AutoFill | OK | Nutná správná struktura formuláře, viz níže |
| Dvoufázové zadávání klíče a hesla | OK | Master input vytvořen až po odstranění prvního formuláře |
| Offline režim | OK | Potvrzen uživatelem |
| SHA-512 ve Zkratce, správný hash | OK | Klient se otevřel |
| SHA-512 ve Zkratce, nesprávný hash / algoritmus | OK | Klient se nespustil |
| Modifikovaný artefakt při nezměněném referenčním hashi | Zbývá | Testovala se změna reference/algoritmu, nikoli prokazatelně změna samotného souboru |
| Velký 5 MiB WASM uvnitř Data URI | Otevření OK | Uživatel potvrdil otevření; kompletní diagnostika této varianty nebyla zaznamenána |
| Velký 10 MiB WASM uvnitř Data URI | FAIL | Zaseknutí |
| Přímý OneDrive import/export a konflikty | Zbývá | Ruční Files import/export ověřen, nikoli kompletní synchronizační proces |
| Export Zkratky jako soubor | Volba dostupná | Import, offline obnova a přenos lokálních cest dosud neověřeny |
| Provisioning klíče přes QR | Návrh | Dosud neotestováno |
| Desktop Windows/Linux | Zbývá | Stejný princip, specifické chování prohlížečů a správců hesel ověřit |

### Dosavadní PoC artefakty

Historické soubory vznikly v konverzaci. Nejsou produkčním kódem; pokud je lokální session nemá, může nový PoC vytvořit od nuly podle tohoto dokumentu.

- vault-poc.html: původní self-contained HTML, WASM add, import/export, heslová pole;
- vault-poc-v2.txt: Data URI s textovým polem; Safari ho vyhodnotilo jako username a klíč doplnilo do následujícího password inputu;
- vault-poc-v3.txt: úspěšná dvoufázová varianta;
- vault-poc-wasm-{1,5,10}m.txt: zvětšené WASM s custom sekcí náhodných dat, ne skutečným kryptografickým kódem.

Pro v3 byl v původním experimentu spočítán SHA-512 (pouze historická reference pro přesně původní bajty):

```text
cef5496ab82d3c33797cfebb66986c4c4233b6e873bbf4f9a33e17c6f1511a918a7efd175594a379f1a288ac8ef9d39c2323ddcbe9bdf74f384db582bf76ef7e
```

Velikostní testy původního monolitu:

| Binární WASM | Data URI (bajty) | Pozorování |
|---:|---:|---|
| cca 1 MiB | 1 868 786 | Připraveno, samostatný výsledek nebyl jednoznačně zaznamenán |
| 5 MiB | 9 325 330 | Otevřelo se |
| 10 MiB | 18 646 010 | Zaseklo se |

Dvojité Base64 (WASM v HTML, HTML v Data URI) násobí binární velikost přibližně 16/9, plus režie. Nevíme, zda limit byl ve Zkratkách, předávání URL nebo Safari. **Není nutné ho dále hledat: iterace 1 mění architekturu na oddělený WASM soubor.**

## 4. Distribuce a řetězec integrity

### 4.1 Build

Bootstrap je samostatný HTML dokument s vloženým CSS a JavaScriptem, bez externích skriptů, fontů, obrázků nebo síťových importů. Výsledný artefakt pro iOS je jediný řádek:

```text
data:text/html;base64,<base64 přesných UTF-8 bajtů HTML>
```

Nezalévat koncovým newline. Použít standardní Base64. Na Linuxu lze pro PoC generovat:

```bash
{
    printf 'data:text/html;base64,'
    base64 -w0 vault-bootstrap.html
} > vault-bootstrap.txt
sha512sum vault-bootstrap.txt vault-bootstrap.html vault-core.wasm
```

Pořadí production buildu:

1. Build Rust/WASM pro wasm32-unknown-unknown, bez síťových závislostí.
2. Finální optimalizace WASM (např. wasm-opt -Oz, pokud je vhodná).
3. Získat SHA-512 přesných finálních bajtů WASM.
4. Vložit očekávaný WASM hash do bootstrapu při bundlingu.
5. Dokončit HTML, včetně CSP a hashů inline skriptů/stylů.
6. Vygenerovat Data URI .txt.
7. Spočítat SHA-512 finálního .txt (a samostatného HTML pro desktop).
8. Vytvořit manifest, dokumentaci pro launcher a release artefakty.

Hash nikdy nepočítat před poslední transformací souboru. Release má reprodukovatelný/přinejmenším deterministický build jako cíl, ne jako již prokázanou vlastnost. Pin toolchainu, závislostí a verzí bundleru, lockfiles, audit skutečných artefaktů. Žádné automatické aktualizace klienta/modulu.

### 4.2 Apple Shortcut — kořen důvěry

Referenční postup pro SHORTCUT.md (lokalizace názvů akcí se může lišit):

1. **Načíst soubor ze složky**: lokální složka Na mém iPhonu/vlt, soubor vault-bootstrap.txt.
2. **Generovat hash**: vstup je načtený soubor, algoritmus SHA-512.
3. **Pokud** vypočtený hash přesně odpovídá lokálně připnuté referenci:
   - **Načíst text ze vstupu**: vstup je původní načtený soubor, ne hash;
   - **Otevřít URL**: výstup předchozí textové akce.
4. **Jinak**: zobrazit upozornění na porušení integrity a ukončit Zkratku.
5. Konec podmínky. Žádná další akce otevírající neověřenou URL.

Nevyžadovat Zkratkou žádné síťové stahování. Ověřit a otevřít obsah ze stejné původní proměnné; neprovádět druhé načtení po kontrole (TOCTOU). Používat ASCII artefakt .txt bez dalších znaků, aby převod souboru na text nezměnil zamýšlený obsah. Zkratku lze přidat na plochu.

**Důvěra ve Zkratku:** uživatel si ji sestaví nebo importuje a ručně zkontroluje proti přesnému Markdownu (všechny akce, větvení, vstupy, absence dalších akcí, hash). Export souboru .shortcut je v iOS dostupný podle uživatelova pozorování. Ověřit import a případné znovuvybrání lokální složky.

Referenční hash musí být získán nezávisle z důvěryhodného vlastního buildu nebo jiného předem důvěryhodného kanálu. Samotný hash, Zkratka a Markdown stažené ze stejného kompromitovaného release neposkytují nezávislý kořen důvěry. Hash není digitální podpis. Později lze zvážit podepsané manifesty (např. ML-DSA), ale pro osobní projekt je ručně schvalovaný hash jednodušší.

### 4.3 Bootstrap ověřuje WASM

Zavaděč po spuštění nabídne výběr lokálního .wasm přes file input. Není schopen automaticky číst okolní soubory, což je správné omezení sandboxu.

- Omezit velikost souboru před arrayBuffer(), zpočátku např. 16 MiB pro testovací modul, později dle měření.
- Načíst přesné binární bajty do Uint8Array.
- Spočítat SHA-512 v JS. Kandidát @noble/hashes (ověřit konkrétní verzi, audit, licenci a bundle; nepoužívat vlastní implementaci SHA-512).
- Porovnat s hashem zabudovaným v ověřeném bootstrapu.
- Při neshodě fail-closed, žádná kompilace/instanciace a žádný vstup tajemství.
- Při shodě ověřit ABI a inicializovat *stejný* buffer, bez dalšího čtení souboru, fetch, dynamického importu nebo spouštění ze vzdálené URL.
- Teprve poté vytvořit přihlašovací formulář.
- Při chybě WASM zobrazit použitelnou diagnostiku bez citlivých dat.

```ts
// Pseudokód; importy jsou bundlovány přímo do HTML.
const bytes = new Uint8Array(await selectedFile.arrayBuffer());
if (bytesToHex(sha512(bytes)) !== EXPECTED_WASM_SHA512) {
  throw new Error("WASM integrity check failed");
}
const { instance } = await WebAssembly.instantiate(bytes, permittedImports);
// Validate exports/ABI, then create unlock UI.
```

Data URI má opaque origin, crypto.subtle zde nebylo dostupné. Kód SHA-512 musí být součástí ověřeného bootstrapu. @noble/hashes je kandidát, konkrétní auditovanou verzi teprve vybrat. Předpokládaná velikost zavaděče včetně Base64 je v desítkách kB; skutečně změřit. 

CSP jako defense-in-depth: default-src 'none'; script-src s hashem bundlovaného skriptu a 'wasm-unsafe-eval'; style-src s hashem stylu; connect-src 'none'; object-src 'none'; frame-src 'none'; form-action 'none'; base-uri 'none'. Nepovolovat obecný unsafe-eval. Prakticky ověřit kompatibilitu Safari/WASM. CSP není úplná izolace sítě (např. navigace); neprohlašovat ji za síťový sandbox. Offline režim s vypnutou Wi-Fi je další praktická možnost ochrany.

## 5. UX: běžné otevření trezoru

1. Uživatel spustí ověřenou Zkratku (desktop: ověřený lokální launcher/HTML).
2. Vybere WASM, bootstrap ověří hash a ABI.
3. Fáze A: Vault ID a Secret key; vyvolá systémové Password AutoFill, Face ID a vybere uloženou položku.
4. Potvrdí klíč; zkontroluje kanonický Base64 formát a přesně 32 dekódovaných B.
5. Odstranit první formulář a vyčistit jeho pole. Fáze B: vytvořit oddělený input pro Master password; zadává se ručně a nenabízí se jeho uložení.
6. Vybere šifrovaný vault soubor; případně jej lze vybírat dříve, dokud nedojde k dešifrování.
7. Odemykání lokálně v Rust/WASM, žádné síťové požadavky.
8. Prohlížení/úpravy, uložení nové šifrované verze a ruční export; uživatel zvolí místo/zkopíruje do OneDrive.
9. Explicitní zamknutí, krátký timeout, zamknutí při skrytí stránky, odstranění plaintextu z UI a invalidace WASM session.

### Důležitý empirický poznatek o AutoFill

Samotné heslové pole v Data URI vedlo na iOS k opakované nabídce „Ověřit a vyplnit“ bez výsledku. Změna prvního pole na text umožnila Safari rozpoznat dvojici username/password, ale klíč skončil v poli pro master password.

Funkční řešení bylo **dvoufázové zadání**:

```html
<form id="credentials" autocomplete="on">
  <label>Vault ID
    <input name="username" type="text" autocomplete="username" value="vault">
  </label>
  <label>Secret key
    <input name="password" type="password" autocomplete="current-password"
           autocapitalize="off" spellcheck="false">
  </label>
  <button type="button" id="next">Potvrdit klíč</button>
</form>
<section id="step2"></section>
```

Zablokovat submit i CSP. Master input **vůbec nevytvářet v DOM před potvrzením klíče**, nikoli pouze skrýt CSS. Po úspěchu odstranit credentials form, teprve potom vytvořit input type=password mimo form, autocomplete=off, autocapitalize=off, spellcheck=false. Pro PoC byl očekávaný klíč vault-poc-key; produkční klient pouze validuje formát a autentizuje data kryptograficky, žádný hardcoded skutečný klíč.

AutoFill není garantií, že si prohlížeč nikdy nenabídne master password k uložení. Ověřit opakovaně i po aktualizaci iOS. Fallback: ruční vložení klíče ze správce hesel (schránka je dodatečné riziko). Pokud se master password nabízí k uložení, odmítnout.

## 6. Provisioning 256bitového klíče a recovery

Jedno kryptograficky náhodné tajemství 32 bajtů, zakódované jako standardní Base64 (44 ASCII znaků včetně paddingu). Není to DEK ani samostatně platné heslo do úložiště. Uchovávat shodné tajemství ve správci hesel jednotlivých zařízení; master password tam neukládat.

- Linux/Windows: osobní správce hesel, např. Chrome Password Manager; zvážit jeho nastavení cloudové synchronizace a ochrany lokálního profilu.
- iPhone: Apple Passwords, testovací položka s názvem Personal Vault, např. vault.example.com jako identifikátor; nejde o navštěvovanou webovou službu.
- Offline záloha: bezpečně uložená nezávislá kopie klíče, kopie ciphertextu a důvěryhodného klienta/Zkratky; master password si pamatovat nebo mít fyzický recovery plán odděleně.

### Přenos nového klíče na telefon

Opticky přes QR, bez online generátoru nebo komunikace se serverem. Na důvěryhodném PC vygenerovat klíč právě jednou a bezpečně jej přenést do desktopového správce a nezávislé zálohy. Příklad demonstrace terminálového QR:

```bash
openssl rand -base64 32 | qrencode -t ANSIUTF8
```

Tento příkaz samostatně vytvoří nový klíč pro každý běh; pro reálný provisioning **nepouštět zvlášť pro jednotlivá zařízení**. QR a zálohu odvodit ze stejného již vytvořeného tajemství, nikoli ze dvou generování. Nevypisovat klíč v argumentech příkazů ani do logů/historie. Omezit terminálový scrollback a záznam obrazovky. QR není šifrovaný, nesmí být fotografován nebo uložen do galerie.

Samostatná Apple Zkratka ImportKey.shortcut:

1. Naskenovat QR (plain text Base64, ne URL, žádné otevírání URL).
2. Validovat formát a dekódovanou délku; odmítnout vše jiné než 32 B.
3. Zkopírovat do schránky s lokální dostupností/expirací, pokud je volba na iOS dostupná.
4. Otevřít Apple Passwords (nebo vyzvat uživatele, aby jej otevřel), ruční vytvoření položky a vložení.
5. Vymazat schránku po potvrzení. Volitelně porovnat krátký otisk klíče SHA-512 na PC a iPhonu.

Přímý zápis do Passwords Zkratkou se nepředpokládá. QR workflow a konkrétní akce ověřit prakticky. Jednorázová schránka při provisioningu je přijatelný vědomý kompromis; běžné odemykání funguje bez schránky. iCloud Keychain / Google sync mohou přenášet uložené tajemství; ověřit nastavení, přístup k účtům a recovery. Není to ekvivalent neexportovatelného hardwarového klíče. Klíč neukládat do OneDrive vedle trezoru ani do repozitáře.

## 7. Kryptografie — předběžný návrh, nikoli finální specifikace

Neimplementovat primitiva ručně. Rust knihovny vybírat podle dokumentace, historie, auditů, side-channel vlastností, údržby a podpory WASM. Před implementací formátu sepsat samostatný CRYPTO-SPEC.md s přesnými binárními rozhraními, doménovou separací, parametry a testovacími vektory.

Cílový kandidát:
- AES-256-GCM (AEAD) pro payload;
- náhodný 256bitový DEK z CSPRNG;
- Argon2id pro heslo, s náhodným alespoň 128bitovým salt a parametry ve formátu;
- HKDF-SHA-512 pro doménově oddělené odvození KEK z výsledku Argon2id a nezávislého 256bitového secret key;
- autentizované zabalení DEK pomocí KEK, samostatný nonce a AAD;
- SHA-512 pro integritu distribuovaných artefaktů (nikoli neklíčovaný hash místo autentizace trezoru).

```mermaid
flowchart TD
    P["Master password"] --> A["Argon2id + náhodný salt"]
    A --> K["Kombinace + HKDF-SHA-512"]
    S["Secret key: 32 náhodných bajtů"] --> K
    K --> E["KEK — 256 bitů"]
    E --> W["AEAD unwrap DEK"]
    D["Wrapped DEK v souboru"] --> W
    W --> X["DEK — 256 bitů"]
    X --> V["AES-256-GCM decrypt / encrypt"]
    C["Ciphertext + nonce + autentizované metadata"] --> V
```

Přesné složení HKDF extract/expand (IKM, salt, info), kódování hesla (UTF-8, zda/ jak normalizovat Unicode), key wrapping a AAD musí být **explicitně specifikovány a přezkoumány**. Nepředpokládat, že obrázek sám definuje bezpečný protokol. KDF parametry musí být interoperabilní a bounded ještě před alokací. Výchozí benchmark Argon2id dle RFC 9106: 64 MiB, t=3, p=4, salt 16 B, výstup 32 B; varianty pro iOS/WASM ověřit, počet lanes nemusí znamenat skutečná vlákna. Nepřepínat automaticky na slabší KDF při nedostatku paměti. Testovat na reálném telefonu, ne pouze v Node.

### Formát trezoru

Nejprve preferovat malé, přesně specifikované schéma před složitými funkcemi. V1 může obsahovat šifrovaný celek (například serializovaná data), což minimalizuje formát a únik metadat. Rozhodnutí mezi šifrováním celého payloadu a jednotlivých položek odložit do crypto spec: druhá možnost snižuje množství plaintextu v paměti, ale zvyšuje složitost nonce managementu a integrity.

Předběžná pole:
- magic, format version, crypto suite ID, vault ID;
- KDF salt + parametry;
- wrapped DEK: nonce, ciphertext, tag;
- payload: nonce, ciphertext, tag;
- revision a případně parent identifier/hash pro detekci běžných konfliktů.

Žádné tajné názvy/URL účtů v hlavičce. Veřejná metadata, která ovlivňují bezpečnost, autentizovat pomocí AAD; přesný layout a kanonickou serializaci definovat. Verze a crypto suite podléhají autentizaci; neznámé hodnoty odmítnout. Parsovat nedůvěryhodná data s přísnými délkami a limity, bez paniky a bez neomezené alokace. Rozlišit poškozený soubor od neznámé verze; při chybě AEAD nezobrazovat plaintext.

Nonce v AES-GCM musí být unikátní pro daný klíč. Navrhnout strategii bezpečnou i při uložení více zařízení, konfliktech a návratu ke staršímu souboru. Pro MVP zvážit nový náhodný DEK při každém úplném zašifrování snapshotu a čerstvé nonce; přesně posoudit i opakované wrap operace pod KEK. Nikdy znovu nepoužít dvojici klíč/nonce. Fallback na Math.random je zakázán.

Změna hesla / klíče může přebalit DEK, ale při reálném podezření na kompromitaci starého tajemství a dostupnosti starých snapshotů je nutné zvážit výměnu DEK, rotaci skutečně ohrožených hesel a historii záloh. Nové šifrování neodstraní staré kopie ciphertextu.

### Postkvantový kontext

Asymetrické algoritmy (RSA, ECDH, podpisy) jsou zásadním cílem postkvantové migrace. Náš trezor neposílá klíč přes asymetrický handshake; používá předsdílené symetrické tajemství a AES-256. ML-KEM tedy není potřebný pro základní operaci šifrování trezoru. SHA-512 a AES-256 byly zvoleny jako konzervativní primitiva s dlouhodobou rezervou. Reálná odolnost závisí na celé konstrukci. Argon2id je pragmatická password KDF volba, nikoli tvrzení souladu s CNSA 2.0. Profil NSA pro národní bezpečnost není totéž co bezpečnostní audit našeho produktu.

Případné PQ podpisy release artefaktů jsou samostatná budoucí oblast. Neprohlašovat projekt za „quantum-proof“, certifikovaný nebo formálně odpovídající CNSA 2.0. Dříve diskutované YubiKey HMAC-SHA1 challenge-response nejsou součástí aktuálního MVP.

## 8. Threat model a bezpečnostní omezení

| Scénář | Cíl / skutečné omezení |
|---|---|
| Únik pouze cloudového ciphertextu | Oba tajné vstupy chybí, předpoklad správné KDF/AEAD |
| Únik ciphertextu + master password | Nezávislé 256bitové tajemství stále chybí |
| Únik ciphertextu + secret key | Zůstává ochrana silným master password a KDF, offline hádání je možné |
| Únik obou tajemství + ciphertext | Trezor je odemykatelný |
| Modifikovaný bootstrap | Očekávané odmítnutí Zkratkou |
| Modifikovaný WASM | Očekávané odmítnutí bootstrapem před instanciací |
| Kompromitace GitHubu | Ověřený lokální artefakt zůstává stejný; nová instalace závisí na nezávislé důvěře |
| Kompromitace uloženého hashe nebo Zkratky | Řetězec integrity může selhat |
| Kompromitovaný autorizovaný klient / browser / OS | Může číst klíče a plaintext; mimo garance řešení |
| Únik paměti otevřeného procesu | WASM není enclave; riziko, mitigace životností dat |
| Rollback platného ciphertextu | AEAD samo rollback neřeší; bez důvěryhodného externího stavu nelze garantovat detekci |
| Smazání / poškození souboru | Nutné nezávislé zálohy, není řešeno šifrováním |
| Časová dostupnost, velikost souboru | DoS a únik velikosti/metadat nejsou eliminovány |

### Práce s pamětí a runtime

- Rust core bez síťových funkcí; přístup k OS z platformní vrstvy. Minimalizovat unsafe kód a WASM imports; žádný WASI, systémové volání, síťové bridge, logování tajemství.
- Entropie v browseru přes crypto.getRandomValues, správně nakonfigurovaný RNG bridge, na desktopu systémový CSPRNG; ověřit selhání bezpečně, žádný fallback.
- Minimalizovat přenos tajemství přes JS a počet kopií; krátkodobé Uint8Array, po použití přepsat vlastní buffery; Rust zeroize/zeroizing buffers (posoudit konkrétní knihovny). Pozor na JS strings, WASM memory.grow, kopie na boundary a optimalizace. Zeroizace je best-effort, ne důkaz likvidace všech kopií.
- Nikdy plaintext do URL, logs, localStorage, sessionStorage, IndexedDB, cache, analytics, crash reports, query string či exportu.
- Nezobrazovat neověřená data pomocí innerHTML, používat textContent nebo bezpečné komponenty. Importované názvy a poznámky považovat za nedůvěryhodné.
- Zamknutí na pagehide/visibilitychange, timeout, explicitní akce. Vymazat GUI, zrušit session a uvolnit klíče. Ověřit suspend/reload/bfcache a omezení životního cyklu na iOS; prohlížeč nemusí garantovat provedení cleanup handleru.
- Nedržet celý trezor v plaintextu déle, než je nezbytné. Později zvážit per-record AEAD a dešifrování on demand; držení hlavního DEK v RAM stále umožňuje dešifrování všech položek při čtení celé paměti.
- Browser a JS hostitel mohou přistupovat k lineární WASM paměti. WASM izolace běžně chrání host před modulem, ne tajemství před škodlivým hostem.
- Swift klient později může využít Keychain, biometrii a hardwarové zabezpečení dle konkrétního OS/HW, ale ne předpokládat obecný Secure Enclave AES runtime.

Kontrola klienta je nezbytná, nikoli dostačující. Bezpečnostně kritické změny a release nechat přezkoumat mimo autora.

## 9. Uložení, synchronizace a obnova

Storage v MVP ruční; automatický sync ve webovém prostředí není předpokladem. iOS file picker může načíst soubor z aplikace Files, OneDrive pokud je dostupný. Export ve zkoušce skončil ve Stažených. Ověřit ruční přemístění do OneDrive, nový import na PC a iPhonu, duplikáty názvu a offline kopii. Nespolehnout se na možnost přímého přepisu původního souboru.

Pro MVP preferovat jeden writer v daném okamžiku. Před úpravou načíst aktuální verzi, vytvořit nový snapshot s revision a jasným názvem, před přepsáním zachovat předchozí ciphertext. Nepoužívat tichý last-write-wins. Revision umožňuje odhalit některé běžné konflikty, není kryptografickou obranou proti rollbacku. Historie cloudových verzí pomáhá obnově, ne důvěrnosti a integritě.

Recovery test: na čistém zařízení z lokální zálohy obnovit (1) důvěryhodný launcher/hash, (2) bootstrap+WASM, (3) šifrovaný soubor, (4) secret key a (5) master password. Nesmí být závislý na hesle nebo 2FA uložených pouze uvnitř obnovovaného trezoru. Minimálně jedna offline záloha dat a samostatná záloha tajemství.

## 10. Struktura veřejného Git repozitáře (návrh)

```text
personal-vault/
  README.md
  SECURITY.md
  LICENSE
  .gitignore
  rust-toolchain.toml
  Cargo.toml
  Cargo.lock
  core/
    Cargo.toml
    src/
  bootstrap/
    src/
    package.json
    package-lock.json
  platforms/
    ios/
      SHORTCUT.md
      IMPORT-KEY.md
      Vault.shortcut         # až po exportu a kontrole, nepředstírat hotový soubor
      ImportKey.shortcut     # totéž
    desktop/
      README.md
  tests/
    vectors/
    fixtures/
    integration/
  experiments/
    iteration-0/
    iteration-1/
  scripts/
    build.*
    verify.*
  docs/
    ARCHITECTURE.md
    THREAT-MODEL.md
    CRYPTO-SPEC.md
    RECOVERY.md
    TEST-MATRIX.md
```

Repo může být veřejné. Skutečné klíče, osobní hesla, osobní vault soubory (ani encrypted), QR, privátní backupy a signing klíče mimo repo. Test fixtures musí být zřetelně syntetické. .gitignore pro *.key, osobní *.enc a lokální data (výjimky explicitně jen test fixtures), secret scanning. Zvolit licenci zvlášť; zatím není rozhodnuta. Přenášet license notices vendored kryptografických závislostí.

Release: vault-bootstrap.txt, vault-bootstrap.html, vault-core.wasm, SHA512SUMS.txt, release metadata a SHORTCUT.md; exportované Zkratky pokud ověřeny a bez osobních cest/tajemství. Dokumentace obsahuje konkrétní hash odpovídající release. Před osobním nasazením lokální build; GitHub Actions lze použít k CI, ale není jediným zdrojem důvěry. 

## 11. Zadání pro lokální session — iterace 1 (nejbližší implementace)

**Cíl:** ověřit oddělený binární WASM a dvoustupňový hash chain na iPhonu. Ještě neimplementovat skutečný trezor ani ostrou kryptografii. Z dosavadních testů známe funkční Data URI, dvoufázový AutoFill a offline režim.

### Implementační plán

1. Inicializovat git repo/workspace, Rust workspace, minimalistický build bootstrapu (TypeScript/JS, bundler dle lokálního setupu, žádný UI framework).
2. Vytvořit malý testovací WASM v Rustu: export abi_version() a add(a,b); výsledek 42 při add(20,22). Nepotřebuje tajemství, síť ani WASI. Zatím lze použít i validní minimální WASM fixture.
3. Vytvořit 1/5/10 MiB varianty modulu s validní custom sekcí; generovat deterministicky v testech, ne komitovat velké artefakty. Jsou to transportní testy, ne výkon skutečné kryptografie.
4. Vybrat/připnout JS SHA-512 knihovnu, bundlovat pouze nutný kód; ověřit SHA-512 známými vektory (prázdný vstup, abc, binární data, větší soubory) proti nezávislé implementaci např. sha512sum.
5. Implementovat HTML bootstrap s diagnostikou: zvolený modul, velikost B, doba hashování, hash match/mismatch, ABI, WASM init v ms, add=42. Nevypisovat citlivá data.
6. Vygenerovat loader s připnutým hashem konkrétního WASM, .txt Data URI a SHA-512 manifestem; pro velikostní varianty samostatný odpovídající loader nebo explicitní testovací allowlist. Ostrý release připíná konkrétní modul.
7. Formulář AutoFill a master password vytvořit až po ověření modulu, použít testovací dvoufázové UX v3. Zachovat import/export syntetického souboru z iterace 0; jasně označit „TEST ONLY“.
8. Implementovat automatizované testy integrity (změněný byte modulu, nekompatibilní ABI, nevalidní WASM, prázdný/velký soubor). Ověřit, že záporný výsledek nepovolí heslová pole ani instanciaci.
9. Dodat artefakty, SHA-512 a krátký přesný SHORTCUT.md. Vytvořit nebo aktualizovat Zkratku na telefonu podle dokumentace.
10. Otestovat na reálném iPhonu a desktopu; zaznamenat přesné verze OS/browseru, velikosti artefaktů a časy. Ověřit i QR provisioning pouze s testovacím klíčem.

### Akceptační kritéria iterace 1

- [ ] Zkratka s originálním bootstrapem otevře klienta offline.
- [ ] Změnit bajt v bootstrap.txt při stejné očekávané SHA-512: nesmí se otevřít.
- [ ] Vybrat odpovídající WASM: hash OK a add(20,22)=42, ABI OK.
- [ ] Vybrat jiný nebo modifikovaný WASM při stejné referenci: blokováno ještě před instanciací.
- [ ] Formulář se objeví pouze po platném modulu; správný testovací AutoFill a následné ruční heslo.
- [ ] Import/export testovacího souboru v režimu letadlo.
- [ ] Samostatné binární WASM 1, 5 a 10 MiB: změřit načtení, hash a inicializaci; bez záseku pro velikost skutečného cílového jádra (orientačně pod 1 MiB).
- [ ] Import/export přes OneDrive a ověření na druhém zařízení.
- [ ] Po ukončení a opětovném spuštění žádné přetrvávající testovací tajemství v klientovi.
- [ ] Export/import Zkratky a ruční audit podle Markdownu, ověření lokální složky.
- [ ] QR import 32B testovacího klíče a shoda otisku, offline.
- [ ] Stejný bootstrap a WASM spustitelné lokálně ve Windows/Linux; test ručního výběru správce hesel.
- [ ] Vše dokumentováno, build a SHA-512 opakovatelné ze zaznamenaných vstupů.

## 12. Další iterace

**Iterace 2 — kryptografická specifikace a Rust core:** threat model, přesné kódování, test vectors, AEAD/KDF knihovny, serializace a validace, CLI a WASM ABI. Otestovat nesprávný klíč, špatné heslo, podvrženou hlavičku, změnu nonce/tag/ciphertext, poškozený a nadlimitní soubor. Fuzz parser, property tests, known-answer tests kryptografie. Benchmark Argon2id a paměti na iPhonu.

**Iterace 3 — syntetický funkční vault:** create/open, seznam položek, create/update/delete, lokální export šifrovaného souboru, zámek, recovery a konflikt. UI jednoduché mobile-first bez externích assetů. Testy žádného plaintextového exportu, storage a logů, nezávislá kontrola kódu.

**Iterace 4 — hardening a release:** audit závislostí, reproducibility challenge, kontrola boundary JS/WASM, paměťové a side-channel vlastnosti, testy release integrity, recovery drill. Verze klienta a řízené migrace formátu. Dokumentace známých omezení a proces aktualizace.

**Budoucnost — nativní klient:** Swift/SwiftUI + Rust FFI (malé C ABI nebo posoudit UniFFI). iOS Keychain s device-bound access control, memory hardening dle HW/OS. Na vývoj ARM64 iOS aplikace počítat s Macem; Mac mini Apple Silicon 16 GB je pro uvažovaný projekt dostatečná startovací konfigurace, 512 GB SSD pohodlnější. Nativní klient není předpokladem nynějšího PoC.

### Bezpečnostní brána před prvním reálným heslem

Všechny klíčové testy musí projít na cílových zařízeních, crypto spec musí být zreviewována, zdrojový kód a finální artefakty prověřeny, recovery prakticky vyzkoušeno. Pokud nejsou, používat zažitý auditovaný správce hesel a tento projekt pouze jako experiment. Projekt zatím NENÍ doporučené produkční řešení pro skutečné přihlašovací údaje.

## 13. Referenční dokumentace pro implementátora

- MDN Data URLs: https://developer.mozilla.org/en-US/docs/Web/URI/Reference/Schemes/data — opaque origin a omezení.
- MDN getRandomValues: https://developer.mozilla.org/en-US/docs/Web/API/Crypto/getRandomValues — CSPRNG v prohlížeči i mimo secure context.
- @noble/hashes: https://github.com/paulmillr/noble-hashes — kandidát pro malý JS SHA-512 bootstrap; zkontrolovat audit vybrané verze.
- RFC 9106 (Argon2): https://www.rfc-editor.org/rfc/rfc9106.html
- RFC 5869 (HKDF): https://www.rfc-editor.org/rfc/rfc5869.html
- NIST SP 800-38D (GCM): https://csrc.nist.gov/pubs/sp/800/38/d/final
- NIST PQC: https://csrc.nist.gov/projects/post-quantum-cryptography
- Apple Zkratky (uživatelská příručka): https://support.apple.com/guide/shortcuts/welcome/ios
- Rust/WASM: https://rustwasm.github.io/docs/book/

Před rozhodnutím o knihovnách, konkrétních kryptografických parametrech a kompatibilitě znovu ověřit aktuální primární dokumentaci. Odkazy slouží jako výchozí podklady, nikoli jako doklad auditu navržené aplikace.

---

**Shrnutí pro implementační session:** Začni iterací 1, vytvoř transparentní offline bootstrap, který ověří binární WASM přes SHA-512 a zachová empiricky funkční dvoufázový AutoFill. Připrav build, artefakty a testovací instrukce. Nejprve ověř celý distribuční řetězec a ergonomii na iPhonu. Nepřeskakuj rovnou k vlastnímu šifrovanému formátu, dokud není crypto spec a threat model dostatečně přesný.
