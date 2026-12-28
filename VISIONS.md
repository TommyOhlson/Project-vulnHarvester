# Vision för Project vulnHarvester

## Vision

**vulnHarvester ska utvecklas från ett Python-skript som sammanställer CVE-information till en webbaserad plattform för att söka, filtrera och bevaka relevanta sårbarheter och hot.** Målet är att göra information från offentliga säkerhetsdatabaser enklare att hitta och använda.

## Nuläge – version 0.1

Idag hämtar vulnHarvester:

- Sårbarheter som lagts till i **CISA KEV de senaste 3 kalenderdagarna**.
- **Kritiska CVE:er (CVSS 9,0–10,0)** publicerade i **NIST NVD de senaste 7 dygnen**.

Skriptet sammanställer resultaten, filtrerar bort viss fysisk nätverksutrustning från NVD-resultatet och skapar rapporter i **CSV och HTML**.

## Utvecklingsplan

### Steg 1 – Valbara datumintervaller

Användaren ska kunna ange egna start- och slutdatum för hämtning från CISA KEV och NIST NVD, i stället för dagens fasta intervaller.

### Steg 2 – Anpassningsbara filter

Användaren ska själv kunna välja vad som ska inkluderas eller exkluderas, exempelvis nätverksutrustning, leverantörer, produkter, datakällor och CVSS-nivåer.

### Steg 3 – Databas och historik

Sårbarhetsinformationen ska kunna lagras och uppdateras utan dubbletter. Det gör det möjligt att söka i tidigare resultat och följa förändringar över tid.

### Steg 4 – Egen webbserver

Bygga en webbaserad tjänst där användaren kan:

- Söka efter CVE-ID, leverantör, produkt eller fritext.
- Filtrera och sortera sårbarheter.
- Se detaljer och länkar till originalkällorna.
- Exportera sökresultat och ta del av uppdaterad information.

### Steg 5 – Hotbevakning

På längre sikt ska användaren kunna spara sökningar, bevaka relevanta produkter och få information om nya eller uppdaterade sårbarheter.

## Slutmål

**En lättanvänd och sökbar plattform för aktuell sårbarhets- och hotinformation, där användaren själv styr vilka uppgifter som är relevanta.**

*Samtliga utvecklingssteg ovan är planerade och ingår inte i version 0.1.*
