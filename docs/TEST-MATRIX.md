# Výsledky testů na zařízeních

## Iterace 1 — iPhone, 2026-12-27

- Artefakt: release `iteration-1`, `vault-bootstrap.txt` (144 234 B), SHA-512 `e2553fdb3b51d0eb…`
- Zařízení: iPhone s displejem 750×1334 (starší model; přesný model a verze iOS nedoplněny)
- Spuštění: Zkratka podle `platforms/ios/SHORTCUT.md`, soubor ve složce `Na mém iPhonu/vlt`
- Testováno jen s testovacími údaji.

| Test | Výsledek | Poznámka |
|---|---|---|
| Zkratka otevře bootstrap z Data URI | OK | Protocol `data:`, secure context `false` |
| Zkratka odmítne neshodu hashe | OK | Testováno starým připnutým hashem proti novému souboru |
| CSP s hashi inline skriptu a stylu, bez `unsafe-inline` | OK | Stránka i WASM se spustily |
| WASM init | OK | 70 684 B, 98 ms |
| AES-256-GCM known answer, SHA-512 | OK | |
| Argon2id 16 MiB, t=3, p=4 | OK | 85 ms |
| Argon2id 32 MiB, t=3, p=4 | OK | 121 ms |
| Argon2id 64 MiB, t=3, p=4 | OK | 225 ms, paměť modulu 65 MiB, výsledek shodný s desktopem |
| `crypto.getRandomValues` | OK | |
| `crypto.subtle`, `navigator.clipboard` | nedostupné | Očekávané u `data:` originu |
| AutoFill klíče do formuláře vytvořeného skriptem | OK | Vyplní pole Secret key |
| Master password se nenabízí k uložení | OK | |
| Kopírování přes `document.execCommand('copy')` | OK | Text lze vložit jinde |
| Zamknutí při odchodu ze Safari | OK | `visibilitychange: hidden` |
| Zamknutí při přepnutí na jiný tab | OK | |
| Výběr souboru nezamyká | OK | Zamyká až odchod z prohlížeče nebo z tabu |
| Režim letadlo | OK | Systém ohlásí chybějící připojení, stránka se přesto otevře a funguje |
| Import souboru | OK | 16 B, otisk spočítán |
| Export souboru | OK | |

Nevysvětlené: jednou se odemčená stránka skryla na 0,3 s a zamkla se (`hidden` → `visible`).
Opakovaný výběr souboru to nezpůsobil.

Netestováno zvlášť: přenos exportu přes OneDrive na druhé zařízení (běžná práce se soubory,
považováno za dané).

Zbývá: QR import klíče,
export a import Zkratky, desktop (Linux `file://` ověřen jen v headless Chrome, Windows vůbec).

## Důsledky pro návrh

- Monolit (WASM vložený v bootstrapu) je potvrzený; oddělený soubor s WASM není potřeba.
- Argon2id má na tomto zařízení rezervu; parametry lze v krypto specifikaci zpřísnit.
- Kopírování hesla ven z trezoru musí používat `execCommand`, ne `navigator.clipboard`.
- Zámek při skrytí stránky nebrání výběru souboru ani exportu.
