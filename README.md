# Project vulnHarvester

**vulnHarvester** är ett Python-skript som hämtar aktuella sårbarheter från **CISA Known Exploited Vulnerabilities (KEV)** och **NIST National Vulnerability Database (NVD)**. Resultaten sammanställs, dubbletter slås ihop och en rapport skapas i **CSV** och **HTML**.

Projekt: [TommyOhlson/Project-vulnHarvester](https://github.com/TommyOhlson/Project-vulnHarvester)

## Funktioner

- Hämtar CVE-poster som **lagts till i CISA KEV under de senaste 3 kalenderdagarna**, inklusive dagens datum.
- Hämtar CVE-poster som **publicerats i NVD under de senaste 7 dygnen** och väljer dem med **CVSS 9,0–10,0** och allvarlighetsgraden `CRITICAL`.
- Läser CVSS-mått från version **4.0, 3.1 och 3.0**, om de finns.
- Exkluderar vissa CVE-poster för **fysisk nätverksutrustning i NVD-resultatet**, baserat på CPE-del `h` och produktnamnsnyckelord.
- Slår ihop poster med samma CVE-ID från båda källorna.
- Sorterar resultatet efter CVSS-poäng och därefter datum, fallande.
- Skapar `vuln_report.csv` och `vuln_report.html`.
- Försöker öppna HTML-rapporten automatiskt i standardwebbläsaren.
- Ger ett tydligt felmeddelande vid nätverks- och DNS-fel, med uppgift om vilken källa som inte kunde nås.
- Avslutar med exitkod `1` vid fel och `0` vid lyckad körning, vilket gör att schemalagda körningar kan upptäcka misslyckanden.

> **Observera:** Filtreringen av fysisk nätverksutrustning görs för NVD-posterna, **inte** för CISA KEV-posterna. CISA-poster saknar också CVSS-poäng i den ursprungliga hämtningen, om de inte kompletteras genom en matchande NVD-post.

## Krav

- Python 3
- Python-paketet [`requests`](https://pypi.org/project/requests/)
- Internetanslutning till CISA:s och NVD:s API:er
- Valfritt: NVD API-nyckel för högre tillåten anropsfrekvens

Övriga importerade moduler ingår i Pythons standardbibliotek.

## Installation

Klona projektet:

```bash
git clone https://github.com/TommyOhlson/Project-vulnHarvester.git
cd Project-vulnHarvester
```

Skapa gärna en virtuell miljö:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Installera beroendet:

```bash
python3 -m pip install requests
```

## Användning

Kör Python-filen som innehåller skriptet. Om filen heter `vulnHarvester.py`:

```bash
python3 vulnHarvester.py
```

> Byt ut `vulnHarvester.py` mot det faktiska filnamnet i ditt repository om det skiljer sig.

Visa hjälp eller versionsnummer:

```bash
python3 vulnHarvester.py --help
python3 vulnHarvester.py --version
```

Versionen som anges i koden är **0.1**. Skriptet har inga andra definierade kommandoradsflaggor.

### Viktigt – rapportfiler och Excel

Rapportfilerna `vuln_report.csv` och `vuln_report.html` genereras på nytt vid varje lyckad körning. Om körningen misslyckas, till exempel på grund av saknad internetanslutning eller DNS-fel, skrivs inga nya rapporter och tidigare filer ligger kvar oförändrade – de kan då vara inaktuella.

**CSV-filen får inte vara öppen i Excel samtidigt som vulnHarvester körs.**

Om CSV-filen är öppen i Excel kan Windows låsa filen för skrivning. Programmet kan då inte uppdatera rapporten och ett `PermissionError` kan uppstå.

Stäng därför eventuella öppna rapportfiler i Excel innan du startar en ny körning av vulnHarvester.

### Valfri NVD API-nyckel

Skriptet läser miljövariabeln `NVD_API_KEY`:

```bash
export NVD_API_KEY="DIN_API_NYCKEL"
python3 vulnHarvester.py
```

API-nyckeln är inte obligatorisk. Utan nyckel använder skriptet längre pauser mellan NVD-anropen. Lägg inte in riktiga API-nycklar i källkod eller Git-commits.

## Datakällor och urval

| Källa | Urval | Data |
| --- | --- | --- |
| **CISA KEV** | Poster med `dateAdded` inom de senaste 3 kalenderdagarna | CVE-ID, leverantör, produkt, sårbarhetsnamn, datum tillagt, åtgärdsfrist och uppgift om ransomware-användning |
| **NIST NVD** | Publicerade senaste 7 dygnen; CVSS minst 9,0 och `CRITICAL`; avvisade CVE:er utesluts | CVE-ID, beskrivning, CVSS, allvarlighetsgrad, publiceringsdatum och information från CPE |

API-adresser:

- [CISA KEV JSON](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)
- [NVD CVE API 2.0](https://services.nvd.nist.gov/rest/json/cves/2.0)

NVD-hämtningen använder sidindelning med upp till **2 000 poster per anrop** och väntar **6 sekunder** mellan sidor utan API-nyckel eller **0,7 sekunder** med nyckel. HTTP-timeout är **30 sekunder** per anrop.

### Filtrering av nätverkshårdvara

NVD-poster filtreras bort om en CPE-matchning har typen `h` (hardware) **och** produktnamnet innehåller något av skriptets nyckelord, till exempel `router`, `switch`, `firewall`, `access_point`, `load_balancer` eller `vpn_gateway`.

Det är en **heuristisk filtrering**, inte en fullständig klassificering. En fysisk enhet kan missas om produktnamnet inte matchar, och en post kan uteslutas om ett nyckelord ger en oavsiktlig träff.

## Rapporter

Följande filer skapas i **den katalog där kommandot körs**:

- **`vuln_report.csv`**: CSV-fil med UTF-8 BOM (`utf-8-sig`), bland annat för kompatibilitet med Excel.
- **`vuln_report.html`**: HTML-tabell med klickbara länkar till CVE-poster hos NVD.

Rapporterna innehåller kolumnerna:

| Kolumn | Innehåll |
| --- | --- |
| `CVE` | CVE-identifierare |
| `Source` | `CISA KEV`, `NIST NVD` eller båda |
| `Vendor` / `Product` | Leverantör och produkt när uppgifterna finns |
| `Vulnerability` | Sårbarhetens namn eller beskrivning |
| `CVSS` / `Severity` | CVSS-poäng och allvarlighetsgrad när de finns |
| `PublishedDate` | Publiceringsdatum från NVD |
| `DateAdded` | Datum då posten lades till i CISA KEV |
| `DueDate` | Åtgärdsfrist från CISA KEV |
| `RansomwareUse` | CISA:s uppgift om användning i ransomware-kampanjer |
| `NVD_URL` | Länk till NVD:s CVE-sida |

**Viktigt:** Filerna skrivs över vid varje ny körning. Byt namn på eller kopiera tidigare rapporter om du vill behålla historik.

## Begränsningar

- Skriptet kontrollerar **offentliga sårbarhetsdatabaser**, inte om dina egna system är sårbara. Det är ingen nätverksskanner.
- CISA KEV och NVD har olika urvalskriterier. En CISA-post behöver inte ha CVSS 9,0–10,0.
- CVSS och produktinformation kan saknas i rapporten.
- CPE-baserad filtrering är inte heltäckande.
- En API-nyckel ökar inte automatiskt antalet träffar, utan påverkar främst anropsbegränsningar.
- Vid nätverksfel eller vissa datafel skriver skriptet ett felmeddelande och avslutar med exitkod `1`. Vid lyckad körning är exitkoden `0`.
- Resultatet påverkas av när källorna uppdateras och när skriptet körs.

## Felsökning

### Ingen internetanslutning eller DNS-fel

Om datorn saknar internetanslutning, har problem med DNS eller står bakom en otillgänglig VPN/proxy avbryts körningen. Programmet visar vilken källa som inte kunde nås, en hänvisning till internetanslutning/DNS samt en teknisk felrad för felsökning. Exempel:

```text
Kan inte nå CISA KEV (www.cisa.gov): kontrollera internetanslutningen och DNS-inställningarna.
Tekniskt fel: HTTPSConnectionPool(host='www.cisa.gov', port=443): Max retries exceeded with url: /sites/default/files/feeds/known_exploited_vulnerabilities.json (Caused by NameResolutionError("HTTPSConnection(host='www.cisa.gov', port=443): Failed to resolve 'www.cisa.gov' ([Errno 11001] getaddrinfo failed)"))
Ingen rapport uppdaterades. Befintliga rapportfiler (vuln_report.csv, vuln_report.html) kan vara inaktuella.
```

Vanliga orsaker och vad du ska kontrollera:

1. **Internetanslutning** – kontrollera att datorn är ansluten till nätet och att andra webbplatser fungerar.
2. **DNS-uppslag** – prova att slå upp värdnamnen:
   ```bash
   nslookup www.cisa.gov
   nslookup services.nvd.nist.gov
   ```
   På Windows kan du rensa DNS-cachen och försöka igen:
   ```powershell
   ipconfig /flushdns
   ```
3. **VPN, proxy och brandvägg** – koppla från VPN eller kontrollera företagets proxy- och brandväggsregler om sådana används.
4. **Alternativt nätverk** – testa att köra programmet från ett annat nätverk för att avgöra om felet är lokalt.

Observera:

- **Exitkod `1`** returneras vid DNS-/anslutningsfel (och andra nätverks-/API-fel). Det gör att schemalagda körningar (cron, Task Scheduler, CI) kan upptäcka att körningen misslyckades. Exitkod `0` betyder att rapporten skapades.
- **Ingen ny rapport skrivs** vid felet. Tidigare `vuln_report.csv` och `vuln_report.html` ligger kvar oförändrade och kan därför vara inaktuella – kör programmet igen när anslutningen fungerar.
- **Känsliga uppgifter** som `NVD_API_KEY` och `apiKey` maskeras som `***` i den tekniska feltexten.

### Övriga fel

**`ModuleNotFoundError: No module named 'requests'`**  
Installera paketet med `python3 -m pip install requests` i den Python-miljö du använder.

**`Nätverks/API-fel`**  
Servern svarade med ett HTTP-fel (t.ex. 404 eller 500) eller anropet tog för lång tid. Kontrollera API-tillgängligheten och eventuella anropsbegränsningar. Prova vid behov en NVD API-nyckel.

**`Fel vid behandling av API-data`**  
API-svaret hade ett oväntat format. Försök igen senare och kontrollera om källornas API har ändrats.

**Rapporten innehåller inga sårbarheter**  
Det kan saknas matchande poster under tidsperioderna. Kontrollera också datum, urval och API-svar.

**HTML-rapporten öppnas inte automatiskt**  
Öppna `vuln_report.html` manuellt i en webbläsare. Filen ska fortfarande ha skapats om rapportgenereringen slutfördes.

## Ansvarsfull användning

Projektet är avsett för informationsinhämtning och prioritering av offentligt dokumenterade sårbarheter. Verifiera alltid uppgifterna mot originalkällorna och bedöm om en sårbarhet faktiskt berör din miljö innan du vidtar åtgärder.

## AI Användnig
Se länkad fil.
- [AI Usage](AI_USAGE.md) – AI Dokumentation

## Flödesschema
![Flödesschema](images/diagram_vuln.png)

## Skärmdumpar
![skärmdump körs](images/dump_run.png)

![skärmdump körs](images/dump_web.png)