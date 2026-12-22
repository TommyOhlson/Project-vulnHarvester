#!/usr/bin/env python3
"""
vulnHarvester
Hämtar:
  - CISA KEV: sårbarheter tillagda de senaste 3 dagarna.
  - NIST NVD: kritiska CVE:er (CVSS 9.0-10.0) publicerade de senaste 30 dagarna.

Fysisk nätverksutrustning filtreras bort med CPE part "h" (hardware)
och produktnamn. Programvara/operativsystem filtreras inte bort enbart
för att leverantören också tillverkar nätverksutrustning.
"""

# csv används för att spara resultat i en fil som Excel kan läsa.
import csv
# html hjälper oss att göra text säker att visa på en webbsida.
import html
# os läser inställningar från datorns miljövariabler.
import os
# re är importerat men används inte i denna version.
import re
# time används för att pausa mellan API-anrop.
import time
# webbrowser försöker öppna den färdiga rapporten.
import webbrowser
# Datumverktyg: dagens datum, aktuell tid och hur många dagar vi går bakåt.
from datetime import date, datetime, timedelta, timezone
# Path gör det enklare att skapa och hitta filer.
from pathlib import Path

# requests hämtar information från webbtjänster via HTTP. Kräver installation.
import requests


# ------------------------------------------------------------
# Inställningar
# ------------------------------------------------------------

CISA_DAYS = 3
NIST_DAYS = 7

CISA_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
NIST_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

RESULTS_PER_PAGE = 2000
REQUEST_TIMEOUT = 30

# Valfri API-nyckel. Sätt miljövariabeln NVD_API_KEY om du har en.
NVD_API_KEY = os.getenv("NVD_API_KEY")

# Avsiktligt relativt snäv lista: filtrera fysisk nätverksutrustning,
# inte all programvara från nätverksleverantörer.
NETWORK_HARDWARE_KEYWORDS = (
    "router",
    "routers",
    "switch",
    "switches",
    "firewall",
    "firewalls",
    "access_point",
    "access point",
    "wireless_controller",
    "wireless controller",
    "wlan_controller",
    "wlan controller",
    "network_appliance",
    "network appliance",
    "security_appliance",
    "security appliance",
    "load_balancer",
    "load balancer",
    "vpn_gateway",
    "vpn gateway",
    "vpn_concentrator",
    "vpn concentrator",
    "sdwan",
    "sd-wan",
    "network_gateway",
    "network gateway",
    "modem",
)


# ------------------------------------------------------------
# Gemensamma hjälpfunktioner
# ------------------------------------------------------------

# Hjälpfunktion: hämta data från en webbadress och omvandla JSON till Python-data.
# params är valfria sökparametrar och headers är valfria HTTP-inställningar.
def get_json(url, params=None, headers=None):
    """Hämtar JSON och ger tydligt fel vid HTTP-problem."""
    response = requests.get(
        url,
        params=params,
        headers=headers,
        timeout=REQUEST_TIMEOUT,
    )
    # Stoppa med fel om servern svarar med exempelvis 404 eller 500.
    response.raise_for_status()
    # Tolka JSON-svaret som listor och dictionaries.
    return response.json()


# En CVE kan ha beskrivningar på flera språk. Vi väljer engelska om möjligt.
def english_description(cve):
    """Hämtar engelsk CVE-beskrivning, om den finns."""
    descriptions = cve.get("descriptions", [])
    for item in descriptions:
        if item.get("lang") == "en":
            return item.get("value", "")
    return descriptions[0].get("value", "") if descriptions else ""


# CVSS är ett poängsystem för hur allvarlig en sårbarhet är (0 till 10).
# Funktionen letar efter tillgängliga versioner och väljer högsta poängen.
def get_cvss(cve):
    """
    Returnerar högsta tillgängliga CVSS 3.x/4.0-poäng.
    CVSS 2.0 används inte eftersom det saknar CRITICAL-nivån.
    """
    metrics = cve.get("metrics", {})
    candidates = []

    for metric_name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for metric in metrics.get(metric_name, []):
            cvss_data = metric.get("cvssData", {})
            score = cvss_data.get("baseScore")
            severity = cvss_data.get("baseSeverity", "")

            if score is None:
                continue

            try:
                score = float(score)
            except (TypeError, ValueError):
                continue

            # Primary föredras vid lika poäng.
            metric_type = metric.get("type", "")
            candidates.append((
                score,
                metric_type == "Primary",
                severity.upper(),
                cvss_data.get("vectorString", ""),
                metric_name,
            ))

    if not candidates:
        return None

    score, _, severity, vector, version = max(
        candidates,
        key=lambda item: (item[0], item[1]),
    )

    return {
        "score": score,
        "severity": severity,
        "vector": vector,
        "version": version,
    }


# CPE identifierar vilka produkter som påverkas av en sårbarhet.
# yield lämnar tillbaka en träff i taget utan att bygga en stor lista.
# yield from fortsätter även i undernoder (nästlade delar).
def iter_cpe_matches(configurations):
    """Går igenom CPE-träffar även i nästlade NVD-konfigurationer."""
    def walk_node(node):
        for match in node.get("cpeMatch", []):
            yield match

        for child in node.get("children", []):
            yield from walk_node(child)

    for configuration in configurations or []:
        for node in configuration.get("nodes", []):
            yield from walk_node(node)


# Returnerar True om minst en påverkad produkt verkar vara fysisk nätverksutrustning.
# OBS: detta är en förenklad namnmatchning, inte en perfekt klassificering.
def is_physical_network_equipment(cve):
    """
    Returnerar True när en påverkad CPE beskriver hårdvara (part h)
    och produktnamnet matchar en känd typ av nätverksutrustning.
    """
    for match in iter_cpe_matches(cve.get("configurations", [])):
        criteria = match.get("criteria", "")
        parts = criteria.split(":")

        # CPE 2.3: cpe:2.3:<part>:<vendor>:<product>:...
        if len(parts) < 5 or parts[0] != "cpe" or parts[1] != "2.3":
            continue

        part = parts[2].lower()
        product = parts[4].lower().replace("-", "_")
        product_spaced = product.replace("_", " ")

        if part != "h":
            continue

        for keyword in NETWORK_HARDWARE_KEYWORDS:
            keyword_normalized = keyword.lower()
            if (
                keyword_normalized in product
                or keyword_normalized in product_spaced
            ):
                return True

    return False


# ------------------------------------------------------------
# CISA KEV
# ------------------------------------------------------------

# CISA KEV är en lista över sårbarheter som är kända för att utnyttjas.
# Vi väljer poster som lades till under det inställda datumintervallet.
def get_cisa_kev():
    """Hämtar CISA KEV-poster som lagts till de senaste CISA_DAYS."""
    # Utgå från datorns lokala kalenderdatum.
    today = date.today()
    # -1 gör att "3 dagar" betyder idag och de två föregående dagarna.
    start_date = today - timedelta(days=CISA_DAYS - 1)

    data = get_json(CISA_URL)
    rows = []

    for vuln in data.get("vulnerabilities", []):
        date_str = vuln.get("dateAdded", "")

        try:
            added = date.fromisoformat(date_str)
        except (TypeError, ValueError):
            continue

        if not start_date <= added <= today:
            continue

        cve_id = vuln.get("cveID", "")
        if not cve_id:
            continue

        rows.append({
            "CVE": cve_id,
            "Source": "CISA KEV",
            "Vendor": vuln.get("vendorProject", ""),
            "Product": vuln.get("product", ""),
            "Vulnerability": vuln.get("vulnerabilityName", ""),
            "CVSS": "",
            "Severity": "",
            "PublishedDate": "",
            "DateAdded": date_str,
            "DueDate": vuln.get("dueDate", ""),
            "RansomwareUse": vuln.get("knownRansomwareCampaignUse", ""),
            "NVD_URL": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        })

    print(f"CISA: {len(rows)} KEV-post(er) under de senaste {CISA_DAYS} dagarna.")
    return rows


# ------------------------------------------------------------
# NIST NVD
# ------------------------------------------------------------

# NIST NVD är en databas över CVE-sårbarheter.
# Vi hämtar publicerade poster sida för sida och filtrerar dem.
def get_nist_cves():
    """
    Hämtar CVE:er publicerade de senaste NIST_DAYS dagarna.
    Filtrerar lokalt på CVSS >= 9.0 och exkluderar fysisk
    nätverksutrustning enligt CPE/product.
    """
    # NVD-filtret använder UTC-tid i stället för lokal tid.
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=NIST_DAYS)

    # NVD kräver båda datumen i utökat ISO-8601-format.
    date_format = "%Y-%m-%dT%H:%M:%S.000Z"
    params = {
        "pubStartDate": start.strftime(date_format),
        "pubEndDate": now.strftime(date_format),
        "resultsPerPage": RESULTS_PER_PAGE,
        "startIndex": 0,
    }

    headers = {"User-Agent": "vulnHarvester/1.0"}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    rows = []
    total_results = None

    # Fortsätt hämta sidor tills alla sökträffar har behandlats.
    while total_results is None or params["startIndex"] < total_results:
        data = get_json(NIST_URL, params=params, headers=headers)

        total_results = data.get("totalResults", 0)
        vulnerabilities = data.get("vulnerabilities", [])

        for item in vulnerabilities:
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            if not cve_id:
                continue

            # NVD kan även returnera avvisade CVE-poster; ta inte med dem.
            if cve.get("vulnStatus", "").lower() == "rejected":
                continue

            cvss = get_cvss(cve)
            # Hoppa över poster utan CVSS eller med poäng under 9,0.
            if not cvss or cvss["score"] < 9.0:
                continue

            # NVD:s CVSS severity ska vara CRITICAL.
            # Poänggränsen är också med för att undvika felklassificering.
            if cvss["severity"] != "CRITICAL":
                continue

            # Hoppa över sårbarheter som matchar hårdvarufiltret.
            if is_physical_network_equipment(cve):
                continue

            # Första berörda CPE används som enkel vendor/product-visning.
            vendor = ""
            product = ""
            for match in iter_cpe_matches(cve.get("configurations", [])):
                criteria = match.get("criteria", "")
                parts = criteria.split(":")
                if len(parts) >= 5 and parts[0] == "cpe" and parts[1] == "2.3":
                    vendor = parts[3].replace("_", " ")
                    product = parts[4].replace("_", " ")
                    break

            published = cve.get("published", "")
            published_date = published[:10] if published else ""

            rows.append({
                "CVE": cve_id,
                "Source": "NIST NVD",
                "Vendor": vendor,
                "Product": product,
                "Vulnerability": english_description(cve),
                "CVSS": f"{cvss['score']:.1f}",
                "Severity": cvss["severity"],
                "PublishedDate": published_date,
                "DateAdded": "",
                "DueDate": "",
                "RansomwareUse": "",
                "NVD_URL": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            })

        params["startIndex"] += len(vulnerabilities)

        if not vulnerabilities:
            break

        # NVD:s gränser: vänta mellan anrop för att undvika throttling.
        if params["startIndex"] < total_results:
            time.sleep(6 if not NVD_API_KEY else 0.7)

    print(
        f"NIST: {len(rows)} kritiska CVE:er efter filtrering "
        f"under de senaste {NIST_DAYS} dagarna."
    )
    return rows


# ------------------------------------------------------------
# Sammanställning och rapporter
# ------------------------------------------------------------

HEADERS = [
    "CVE",
    "Source",
    "Vendor",
    "Product",
    "Vulnerability",
    "CVSS",
    "Severity",
    "PublishedDate",
    "DateAdded",
    "DueDate",
    "RansomwareUse",
    "NVD_URL",
]


# Samma CVE kan finnas i båda källorna. Här slås dubbletter ihop.
# En dictionary (merged) använder CVE-numret som unik nyckel.
def merge_vulnerabilities(cisa_rows, nist_rows):
    """Slår ihop samma CVE och behåller information från båda källorna."""
    merged = {}

    # + sätter ihop listorna; varje rad granskas en i taget.
    for raw_row in cisa_rows + nist_rows:
        # Normalisera raderna så att funktionen även klarar saknade/tomma fält.
        row = {field: raw_row.get(field, "") for field in HEADERS}
        cve_id = row.get("CVE", "")
        if not cve_id:
            continue

        if cve_id not in merged:
            merged[cve_id] = row
            continue

        current = merged[cve_id]
        sources = set(filter(None, current["Source"].split(" + ")))
        sources.update(filter(None, row["Source"].split(" + ")))
        current["Source"] = " + ".join(sorted(sources))

        # Fyll tomma fält med information från den andra källan.
        for key, value in row.items():
            if value not in ("", None) and current.get(key) in ("", None):
                current[key] = value

    def sort_key(row):
        try:
            score = float(row.get("CVSS") or 0.0)
        except (TypeError, ValueError):
            score = 0.0
        return score, row.get("PublishedDate") or row.get("DateAdded") or ""

    # Sortera med högst CVSS först; datum används som nästa sorteringsnyckel.
    return sorted(merged.values(), key=sort_key, reverse=True)


# Gör två rapporter av samma lista: CSV (kalkylblad) och HTML (webbsida).
def generate_reports(rows):
    """Skriver CSV och HTML med samma data."""
    csv_path = Path("vuln_report.csv")
    html_path = Path("vuln_report.html")

    # "w" skriver filen på nytt. utf-8-sig fungerar ofta bra med svensk text i Excel.
    with csv_path.open("w", newline="", encoding="utf-8-sig") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=HEADERS)
        writer.writeheader()
        writer.writerows(rows)

    table_rows = []
    for row in rows:
        cells = []
        for field in HEADERS:
            value = row.get(field, "")
            if field == "NVD_URL" and value:
                safe_url = html.escape(str(value), quote=True)
                cells.append(
                    f'<td><a href="{safe_url}" target="_blank">NVD</a></td>'
                )
            else:
                cells.append(f"<td>{html.escape(str(value))}</td>")
        table_rows.append("<tr>" + "".join(cells) + "</tr>")

    if not table_rows:
        table_rows.append(
            f'<tr><td colspan="{len(HEADERS)}">'
            "Inga sårbarheter hittades för perioderna."
            "</td></tr>"
        )

    header_html = "".join(
        f"<th>{html.escape(field)}</th>" for field in HEADERS
    )

    page = f"""<!doctype html>
<html lang="sv">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>vulnHarvester rapport</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 24px; }}
    h1 {{ margin-bottom: 8px; }}
    .meta {{ color: #555; margin-bottom: 8px; }}
    .table-wrap {{ overflow-x: auto; }}
    table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
    th, td {{ border: 1px solid #ccc; padding: 8px; text-align: left;
              vertical-align: top; }}
    th {{ background: #f4f4f4; position: sticky; top: 0; }}
    tr:nth-child(even) {{ background: #fafafa; }}
  </style>
</head>
<body>
  <h1>vulnHarvester – sårbarhetsrapport</h1>
  <p class="meta">CISA KEV: senaste {CISA_DAYS} dagarna.</p>
  <p class="meta">NIST NVD: senaste {NIST_DAYS} dagarna, CVSS 9.0–10.0.</p>
  <p class="meta">Fysisk nätverksutrustning exkluderas via CPE hardware
  och produktnamn. Totalt antal unika CVE:er: {len(rows)}.</p>
  <div class="table-wrap">
    <table>
      <thead><tr>{header_html}</tr></thead>
      <tbody>{''.join(table_rows)}</tbody>
    </table>
  </div>
</body>
</html>"""

    # Spara hela HTML-sidan på disk.
    html_path.write_text(page, encoding="utf-8")

    print(f"CSV-fil skapad: {csv_path.resolve()}")
    print(f"HTML-rapport skapad: {html_path.resolve()}")
    print(f"Totalt {len(rows)} unika CVE:er.")

    # Försök visa rapporten i standardwebbläsaren.
    webbrowser.open(html_path.resolve().as_uri())


# Huvudfunktionen bestämmer i vilken ordning allt körs.
def main():
    try:
        cisa_rows = get_cisa_kev()
        nist_rows = get_nist_cves()
        all_rows = merge_vulnerabilities(cisa_rows, nist_rows)
        generate_reports(all_rows)
    # Hantera exempelvis nätverksfel utan en lång felutskrift.
    except requests.RequestException as error:
        print(f"Nätverks/API-fel: {error}")
    except (ValueError, KeyError) as error:
        print(f"Fel vid behandling av API-data: {error}")


# Kör bara main() när filen startas direkt, inte när den importeras.
if __name__ == "__main__":
    main()
