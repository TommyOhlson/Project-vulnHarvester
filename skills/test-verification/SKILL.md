---
name: test-verification
description: Planera och verifiera tester för vulnHarvester, inklusive API-data, filtrering, sammanslagning och CSV/HTML-rapporter. Använd vid funktionella ändringar och före PR.
---

# Test Verification

## Syfte
Verifiera att ändringar fungerar och inte orsakar regressioner i vulnHarvester. Projektet ska förbli plattformsoberoende och Python-baserat.

## Arbetssätt
1. Identifiera berörda funktioner och möjliga sidoeffekter.
2. Läs befintliga tester och projektets beroenden innan nya tester föreslås.
3. Föreslå eller komplettera tester för ändringens beteende.
4. Kör relevanta tester om miljön tillåter det.
5. Redovisa exakta kommandon och faktiska resultat.

## Prioriterade testområden
- API-svar: giltig JSON, tomma svar, saknade fält, felaktiga datatyper, HTTP-fel och timeout.
- Datum och filtrering: gränsdatum, tidszoner och konfigurerade tidsintervall.
- CVSS: saknade värden, olika CVSS-versioner och gränsen för CRITICAL.
- CISA/NIST-sammanslagning: dubbletter, kompletterade fält och saknade CVE-ID.
- Filtrering av fysisk nätverksutrustning: kontrollera både träffar och falska positiva resultat.
- CSV/HTML: rubriker, tomma resultat, specialtecken och säker escaping.
- Plattformsoberoende: använd portabla Python-standardbibliotek och undvik antaganden om Windows- eller Unix-specifika sökvägar.

## Regler
- Tester ska inte vara beroende av att externa API:er är tillgängliga. Mocka nätverksanrop i automatiserade tester.
- Gör inte verkliga API-anrop i tester om det inte uttryckligen efterfrågas.
- Ändra inte produktionskod enbart för att få ett test att passera utan att förklara varför.
- Kör inte destruktiva kommandon eller skriv över användarens data.
- Påstå aldrig att tester passerat om de inte faktiskt har körts.
- Om tester saknas eller inte kan köras: redovisa det tydligt och föreslå nästa steg.

## Rapportera
Ange:
- Vilka tester som kördes och exakta kommandon.
- Resultat: godkänt, misslyckat eller ej kört.
- Eventuella regressioner eller begränsningar.
- Vad som återstår att verifiera.
