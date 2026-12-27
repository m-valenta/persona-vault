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

Názvy odpovídají české lokalizaci iOS, jak byly ověřeny na telefonu.

1. **Text** — očekávaný hash: `<128 hex znaků, malá písmena>`.
2. **Načíst soubor ze složky** — složka `vlt`, na cestě `vault-bootstrap.txt`.
3. **Generovat hašovací kód** — `SHA512` ze vstupu *Soubor* (výstup kroku 2).
4. **Pokud** — *Hašovací kód* **je** *Text* (výstup kroku 1).
5. &nbsp;&nbsp;**Načíst text ze vstupu** — vstup: *Soubor* z kroku 2 (ne hašovací kód).
6. &nbsp;&nbsp;**Otevřít** — vstup: *Text* z kroku 5 (ne očekávaný hash z kroku 1).
7. **Jinak**
8. &nbsp;&nbsp;**Zobrazit upozornění** — „Consistency check failed!"
9. &nbsp;&nbsp;**Zastavit tuto zkratku**
10. **Konec části Když**

Za krokem 10 nesmí být žádná další akce. Soubor se čte jen jednou, v kroku 2.

Kroky 5 a 6 musí být **uvnitř** větve „Pokud". Varianta, kde větev „Pokud" zůstane
prázdná a otevření následuje až za „Konec části Když", funguje také, ale spoléhá jen na
krok 9: kdyby se „Zastavit tuto zkratku" smazalo, otevřel by se i neověřený soubor.

Rovnocenná kratší varianta: krok 1 vynechat a hash napsat přímo do podmínky v kroku 4.

## Šablona

`Vault-template.shortcut` je tato Zkratka bez hashe a bez vazby na konkrétní zařízení,
podepsaná Applem pro import kýmkoli. Při importu se iOS zeptá na hash, složku a název
souboru.

- Hash zadej z **vlastního buildu**. Nevyplněná šablona nic neotevře.
- Import nenahrazuje kontrolu: po importu projdi seznam níže.
- Obsah souboru lze před importem vypsat: `python3 scripts/shortcut_dump.py platforms/ios/Vault-template.shortcut`.
- Podpisový certifikát Applu v souboru má omezenou platnost (do ledna 2028); ruční
  sestavení podle kroků výše funguje vždy.

## Kontrola Zkratky (ruční audit)

- [ ] Přesně 10 akcí v uvedeném pořadí, žádná navíc.
- [ ] Krok 3 hashuje soubor z kroku 2, algoritmus SHA512.
- [ ] Krok 4 porovnává typem „je" (ne „obsahuje") s textem z kroku 1.
- [ ] Krok 5 bere soubor z kroku 2, ne hašovací kód ani nové načtení.
- [ ] Krok 6 otevírá text z kroku 5, ne očekávaný hash z kroku 1.
- [ ] Kroky 5 a 6 jsou odsazené pod „Pokud", nad „Jinak"; za „Konec části Když" nic není.
- [ ] Očekávaný hash má 128 znaků a souhlasí s vlastním buildem.
- [ ] Žádná akce pracující se sítí.

## Negativní test

Zkopíruj `vault-bootstrap.txt`, v kopii změň jeden znak (např. poslední písmeno před
případným `=`), nahraď jím soubor ve složce `vlt` a spusť Zkratku beze změny hashe.
Musí se zobrazit upozornění a Safari se nesmí otevřít. Potom vrať původní soubor.
