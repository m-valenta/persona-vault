# Zkratka „Vault" (iOS) — iterace 1

Zkratka je kořen důvěry: načte lokální soubor, ověří jeho SHA-512 proti připnuté
hodnotě a otevře **tentýž načtený obsah** v Safari. Nic nestahuje.

Názvy akcí se mohou podle verze a jazyka iOS mírně lišit.

## Příprava

1. Na počítači: `node scripts/build.mjs`.
2. Přenes `dist/vault-bootstrap.txt` do telefonu do složky `Na mém iPhonu/vlt`
   (kabel, AirDrop, Files). Soubor je jeden řádek ASCII bez koncového newline.
3. Referenční hash je řádek `vault-bootstrap.txt` v `dist/SHA512SUMS.txt` z **vlastního
   buildu**. Hash stažený ze stejného místa jako soubor nic nedokazuje.

## Akce

1. **Načíst soubor ze složky** — složka `vlt`, cesta `vault-bootstrap.txt`.
   Vypnout „Zobrazit výběr dokumentu".
2. **Generovat hash** — vstup: *Soubor* z kroku 1, typ: **SHA512**.
3. **Pokud** — *Hash* **je** `<128 hex znaků, malá písmena>`.
4. &nbsp;&nbsp;**Načíst text ze vstupu** — vstup: *Soubor* z kroku 1 (ne hash).
5. &nbsp;&nbsp;**Otevřít URL** — vstup: *Text* z kroku 4.
6. **Jinak**
7. &nbsp;&nbsp;**Zobrazit upozornění** — „Integrita bootstrapu NESOUHLASÍ. Neotevírám."
8. &nbsp;&nbsp;**Zastavit tuto zkratku**
9. **Ukončit Pokud**

Za krokem 9 nesmí být žádná další akce. Soubor se čte jen jednou, v kroku 1.

## Kontrola Zkratky (ruční audit)

- [ ] Přesně 9 akcí v uvedeném pořadí, žádná navíc.
- [ ] Krok 2 hashuje soubor z kroku 1, algoritmus SHA512.
- [ ] Krok 4 bere soubor z kroku 1, ne výstup kroku 2 ani nové načtení.
- [ ] Připnutý hash má 128 znaků a souhlasí s vlastním buildem.
- [ ] Žádná akce pracující se sítí.

## Negativní test

Zkopíruj `vault-bootstrap.txt`, v kopii změň jeden znak (např. poslední písmeno před
případným `=`), nahraď jím soubor ve složce `vlt` a spusť Zkratku beze změny hashe.
Musí se zobrazit upozornění a Safari se nesmí otevřít. Potom vrať původní soubor.
