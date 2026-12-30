#!/usr/bin/env python3
"""
vulnHarvester
Hämtar två källor och skapar en sammanställd rapport (CSV + HTML):
- CISA KEV: sårbarheter som lagts till de senaste 3 dagarna.
- NIST NVD: kritiska CVE:er (CVSS 9.0–10.0) publicerade de senaste 7 dagarna.

Fysisk nätverksutrustning filtreras bort med hjälp av CPE (part "h") och produktnamn.
"""
import csv, html, os, re, sys, time, webbrowser
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse
import requests
import argparse

#--- versionshantering till argparse ---
VERSION = "0.1"

def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Hämtar CISA KEV (3 dagar) och kritiska NVD-CVE:er (7 dagar) och skapar CSV/HTML-rapport." #Help skapas automatiskt av python
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return parser.parse_args(argv)

# --- Inställningar ---
CISA_DAYS = 3          # Antal dagar bakåt för CISA KEV
NIST_DAYS = 7          # Antal dagar bakåt för NVD (baserat på publiceringsdatum)
CISA_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NIST_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
RESULTS_PER_PAGE = 2000  # Max antal resultat per NVD-anrop (API-gräns)
TIMEOUT = 30             # Timeout i sekunder för HTTP-anrop
NVD_API_KEY = os.getenv("NVD_API_KEY")  # Valfri API-nyckel från miljövariabel (ger högre takt)

CSV_FILENAME = "vuln_report.csv"
HTML_FILENAME = "vuln_report.html"

# Nyckelord som används för att känna igen fysisk nätverksutrustning.
# Matchningen görs mot produktnamnet i CPE-poster.
NETWORK_HARDWARE_KEYWORDS = (
    "router", "routers", "switch", "switches", "firewall", "firewalls",
    "access_point", "access point", "wireless_controller", "wireless controller",
    "wlan_controller", "wlan controller", "network_appliance", "network appliance",
    "security_appliance", "security appliance", "load_balancer", "load balancer",
    "vpn_gateway", "vpn gateway", "vpn_concentrator", "vpn concentrator",
    "sdwan", "sd-wan", "network_gateway", "network gateway", "modem",
)

# Kolumner som skrivs i både CSV och HTML.
HEADERS = ["CVE", "Source", "Vendor", "Product", "Vulnerability", "CVSS", "Severity",
           "PublishedDate", "DateAdded", "DueDate", "RansomwareUse", "NVD_URL"]


class SourceUnreachableError(Exception):
    """Nätverks-/DNS-fel vid hämtning från en specifik källa."""

    def __init__(self, source, url, original):
        self.source = source
        self.url = url
        self.host = urlparse(url).hostname or url
        self.original = original
        super().__init__(f"Kan inte nå {source} ({self.host}): {original}")


def sanitize_error_text(text):
    """Tar bort hemligheter (t.ex. NVD_API_KEY) ur teknisk feltext före utskrift."""
    sanitized = str(text)
    if NVD_API_KEY:
        sanitized = sanitized.replace(NVD_API_KEY, "***")
    # Dölj eventuella apiKey-parametrar eller -huvuden som kan följa med i feltexten.
    sanitized = re.sub(r"(?i)(apikey\s*[=:]\s*['\"]?)[^&'\"\s,)\]]+", r"\1***", sanitized)
    sanitized = re.sub(r"(?i)(authorization\s*[:=]\s*['\"]?(?:bearer\s+)?)[^\s'\",)]+", r"\1***", sanitized)
    return sanitized


def get_json(url, params=None, headers=None, source=None):
    """Hämtar en URL och returnerar svaret som JSON (Python-dict/lista)."""
    try:
        r = requests.get(url, params=params, headers=headers, timeout=TIMEOUT)
        r.raise_for_status()  # Ger fel om servern svarar med t.ex. 404/500
        return r.json()
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
        # DNS-fel (NameResolutionError) och andra anslutningsfel hamnar här.
        raise SourceUnreachableError(source or url, url, e) from e


def english_description(cve):
    """Plockar ut engelsk beskrivning av en CVE (fallback till första om engelska saknas)."""
    descs = cve.get("descriptions", [])
    return next((d.get("value", "") for d in descs if d.get("lang") == "en"),
                descs[0].get("value", "") if descs else "")


def get_cvss(cve):
    """Returnerar högsta tillgängliga CVSS 3.x/4.0-poäng (Primary föredras vid lika poäng)."""
    best = None
    # Gå igenom CVSS-versioner i prioritetsordning
    for name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in cve.get("metrics", {}).get(name, []):
            data = m.get("cvssData", {})
            score = data.get("baseScore")
            if score is None:
                continue
            try:
                score = float(score)
            except (TypeError, ValueError):
                continue
            # (poäng, är Primary, severity, vektor, versionsnamn)
            cand = (score, m.get("type") == "Primary", (data.get("baseSeverity") or "").upper(),
                    data.get("vectorString", ""), name)
            if best is None or cand[:2] > best[:2]:
                best = cand
    if not best:
        return None
    score, _, severity, vector, version = best
    return {"score": score, "severity": severity, "vector": vector, "version": version}


def iter_cpe_matches(configurations):
    """Itererar över alla CPE-matchningar, även i nästlade noder i NVD-konfigurationer."""
    for cfg in configurations or []:
        stack = list(cfg.get("nodes", []))  # Stack för enkel djup-först-genomgång
        while stack:
            node = stack.pop()
            yield from node.get("cpeMatch", [])    # Lämna tillbaka matchningar i noden
            stack.extend(node.get("children", []))  # Lägg till barnnoder för fortsatt sökning


def is_physical_network_equipment(cve):
    """Avgör om CVE:n verkar gälla fysisk nätverksutrustning (CPE part 'h' + nyckelord)."""
    for match in iter_cpe_matches(cve.get("configurations", [])):
        parts = (match.get("criteria") or "").split(":")
        # CPE 2.3-format: cpe:2.3:<part>:<vendor>:<product>:...
        if len(parts) < 5 or parts[0] != "cpe" or parts[1] != "2.3" or parts[2].lower() != "h":
            continue
        product = parts[4].lower().replace("-", "_")
        spaced = product.replace("_", " ")
        # Matcha mot kända produktnamn för nätverkshårdvara
        if any(k in product or k in spaced for k in NETWORK_HARDWARE_KEYWORDS):
            return True
    return False


def get_cisa_kev():
    """Hämtar CISA KEV och returnerar poster som lagts till inom de senaste CISA_DAYS dagarna."""
    today = date.today()
    start = today - timedelta(days=CISA_DAYS - 1)  # t.ex. 3 dagar = idag + 2 dagar bakåt
    rows = []
    for v in get_json(CISA_URL, source="CISA KEV").get("vulnerabilities", []):
        cve_id = v.get("cveID", "")
        try:
            added = date.fromisoformat(v.get("dateAdded", ""))  # Datumformat: YYYY-MM-DD
        except (TypeError, ValueError):
            continue
        # Ta bara med poster med giltigt CVE-ID och datum inom intervallet
        if not cve_id or not (start <= added <= today):
            continue
        rows.append({
            "CVE": cve_id, "Source": "CISA KEV", "Vendor": v.get("vendorProject", ""),
            "Product": v.get("product", ""), "Vulnerability": v.get("vulnerabilityName", ""),
            "CVSS": "", "Severity": "", "PublishedDate": "", "DateAdded": v.get("dateAdded", ""),
            "DueDate": v.get("dueDate", ""), "RansomwareUse": v.get("knownRansomwareCampaignUse", ""),
            "NVD_URL": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        })
    print(f"CISA: {len(rows)} KEV-post(er) under de senaste {CISA_DAYS} dagarna.")
    return rows


def get_nist_cves():
    """Hämtar kritiska NVD-CVE:er (CVSS 9.0–10.0) från de senaste NIST_DAYS dagarna."""
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=NIST_DAYS)
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"  # Datumformat som NVD API kräver
    params = {"pubStartDate": start.strftime(fmt), "pubEndDate": now.strftime(fmt),
              "resultsPerPage": RESULTS_PER_PAGE, "startIndex": 0}
    headers = {"User-Agent": "vulnHarvester/1.0", **({"apiKey": NVD_API_KEY} if NVD_API_KEY else {})}

    rows, total = [], None
    # Paginering: hämta sida för sida tills alla resultat är behandlade
    while total is None or params["startIndex"] < total:
        data = get_json(NIST_URL, params=params, headers=headers, source="NIST NVD")
        total = data.get("totalResults", 0)
        vulns = data.get("vulnerabilities", [])

        for item in vulns:
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            # Hoppa över poster utan ID och avvisade (Rejected) CVE:er
            if not cve_id or cve.get("vulnStatus", "").lower() == "rejected":
                continue

            cvss = get_cvss(cve)
            # Filtrera: måste ha CVSS >= 9.0, vara CRITICAL och inte vara nätverkshårdvara
            if not cvss or cvss["score"] < 9.0 or cvss["severity"] != "CRITICAL" or is_physical_network_equipment(cve):
                continue

            # Försök plocka ut vendor/product från första CPE-träffen för visning
            vendor = product = ""
            for m in iter_cpe_matches(cve.get("configurations", [])):
                p = (m.get("criteria") or "").split(":")
                if len(p) >= 5 and p[0] == "cpe" and p[1] == "2.3":
                    vendor, product = p[3].replace("_", " "), p[4].replace("_", " ")
                    break

            published = cve.get("published", "")
            rows.append({
                "CVE": cve_id, "Source": "NIST NVD", "Vendor": vendor, "Product": product,
                "Vulnerability": english_description(cve), "CVSS": f"{cvss['score']:.1f}",
                "Severity": cvss["severity"], "PublishedDate": published[:10] if published else "",
                "DateAdded": "", "DueDate": "", "RansomwareUse": "",
                "NVD_URL": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            })

        # Flytta startindex till nästa sida
        params["startIndex"] += len(vulns)
        if not vulns:
            break
        # Pausa mellan anrop för att undvika rate limit (kortare paus med API-nyckel)
        if params["startIndex"] < total:
            time.sleep(0.7 if NVD_API_KEY else 6)

    print(f"NIST: {len(rows)} kritiska CVE:er efter filtrering under de senaste {NIST_DAYS} dagarna.")
    return rows


def merge_vulnerabilities(cisa_rows, nist_rows):
    """Slår ihop rader från båda källor. Samma CVE-ID blir en rad med kombinerad info."""
    merged = {}
    for raw in cisa_rows + nist_rows:
        # Normalisera raden så att alla kolumner finns
        row = {k: raw.get(k, "") for k in HEADERS}
        cve_id = row["CVE"]
        if not cve_id:
            continue

        # Om CVE:n är ny: lägg in den. Annars: komplettera den befintliga raden.
        cur = merged.setdefault(cve_id, row)
        if cur is row:
            continue

        # Slå ihop källnamn (t.ex. "CISA KEV + NIST NVD")
        cur["Source"] = " + ".join(sorted(set(filter(None, cur["Source"].split(" + "))) |
                                           set(filter(None, row["Source"].split(" + ")))))
        # Fyll i tomma fält med värden från den andra källan
        for k, v in row.items():
            if v not in ("", None) and cur.get(k) in ("", None):
                cur[k] = v

    def key(r):
        # Sorteringsnyckel: högst CVSS först, sedan datum
        try:
            score = float(r.get("CVSS") or 0.0)
        except (TypeError, ValueError):
            score = 0.0
        return (score, r.get("PublishedDate") or r.get("DateAdded") or "")

    return sorted(merged.values(), key=key, reverse=True)


def generate_reports(rows):
    """Skriver resultatet till CSV och HTML, och öppnar HTML-rapporten i webbläsaren."""
    csv_path = Path(CSV_FILENAME)
    html_path = Path(HTML_FILENAME)

    # Skriv CSV (utf-8-sig ger bra kompatibilitet med Excel på svenska system)
    with csv_path.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=HEADERS)
        w.writeheader()
        w.writerows(rows)

    # Bygg HTML-tabellrader
    body = []
    for row in rows:
        cells = []
        for h in HEADERS:
            v = row.get(h, "")
            if h == "NVD_URL" and v:
                # Gör URL:en klickbar
                cells.append(f'<td><a href="{html.escape(str(v), quote=True)}" target="_blank">NVD</a></td>')
            else:
                # html.escape skyddar mot trasig HTML / oväntade tecken
                cells.append(f"<td>{html.escape(str(v))}</td>")
        body.append("<tr>" + "".join(cells) + "</tr>")
    if not body:
        body.append(f'<tr><td colspan="{len(HEADERS)}">Inga sårbarheter hittades för perioderna.</td></tr>')

    # Enkel HTML-sida med inbäddad CSS
    page = f"""<!doctype html>
<html lang="sv">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
  <title>vulnHarvester rapport</title>
  <style>
    body{{font-family:Arial,sans-serif;margin:24px}} h1{{margin-bottom:8px}}
    .meta{{color:#555;margin-bottom:8px}} .table-wrap{{overflow-x:auto}}
    table{{border-collapse:collapse;width:100%;font-size:13px}}
    th,td{{border:1px solid #ccc;padding:8px;text-align:left;vertical-align:top}}
    th{{background:#f4f4f4;position:sticky;top:0}} tr:nth-child(even){{background:#fafafa}}
  </style>
</head>
<body>
  <h1>vulnHarvester – sårbarhetsrapport</h1>
  <p class="meta">CISA KEV: senaste {CISA_DAYS} dagarna.</p>
  <p class="meta">NIST NVD: senaste {NIST_DAYS} dagarna, CVSS 9.0–10.0.</p>
  <p class="meta">Fysisk nätverksutrustning exkluderas via CPE hardware och produktnamn. Totalt antal unika CVE:er: {len(rows)}.</p>
  <div class="table-wrap"><table>
    <thead><tr>{"".join(f"<th>{html.escape(h)}</th>" for h in HEADERS)}</tr></thead>
    <tbody>{"".join(body)}</tbody>
  </table></div>
</body>
</html>"""
    html_path.write_text(page, encoding="utf-8")

    print(f"CSV-fil skapad: {csv_path.resolve()}")
    print(f"HTML-rapport skapad: {html_path.resolve()}")
    print(f"Totalt {len(rows)} unika CVE:er.")
    webbrowser.open(html_path.resolve().as_uri())  # Öppna rapporten i webbläsaren


def _print_stale_report_warning():
    print(f"Ingen rapport uppdaterades. Befintliga rapportfiler ({CSV_FILENAME}, {HTML_FILENAME}) kan vara inaktuella.")


def main(argv=None):
    """Kör hela flödet: hämta -> slå ihop -> skapa rapporter.

    Returnerar 0 vid lyckad körning och 1 vid fel, så att schemalagda körningar
    (cron, Task Scheduler, CI) kan upptäcka misslyckanden via exitkoden.
    """
    parse_args(argv)  # kollar flaggor
    try:
        rows = merge_vulnerabilities(get_cisa_kev(), get_nist_cves())
        generate_reports(rows)
        return 0
    except SourceUnreachableError as e:
        # Tydligt meddelande för det vanligaste felet: saknad internetanslutning/DNS.
        print(f"Kan inte nå {e.source} ({e.host}): kontrollera internetanslutningen och DNS-inställningarna.")
        print(f"Tekniskt fel: {sanitize_error_text(e.original)}")
        _print_stale_report_warning()
        return 1
    except requests.RequestException as e:
        # Fångar övriga nätverksfel, timeout, HTTP-fel m.m.
        print(f"Nätverks/API-fel: {sanitize_error_text(e)}")
        _print_stale_report_warning()
        return 1
    except (ValueError, KeyError) as e:
        # Fångar oväntat dataformat i API-svar
        print(f"Fel vid behandling av API-data: {e}")
        _print_stale_report_warning()
        return 1


# Gör att main() bara körs när filen startas direkt (inte vid import).
if __name__ == "__main__":
    sys.exit(main())