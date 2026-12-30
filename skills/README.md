# Agent Skills – vulnHarvester

Det här biblioteket innehåller återanvändbara Agent Skills för AI-agenter som arbetar med **vulnHarvester**.

Skillsen ger agenten gemensamma instruktioner för säkerhetsgranskning och testverifiering. Syftet är att göra arbetet mer konsekvent, spårbart och säkert.

## Tillgängliga skills

### 1. security-review

**Plats:** `skills/security-review/SKILL.md`

Används vid säkerhetsrelaterade kodändringar och inför Pull Requests när det är relevant.

Granskar bland annat:

- Säker hantering av API-anrop mot CISA och NIST.
- Validering och hantering av extern JSON-data.
- Hantering av API-nycklar och känslig information.
- HTML-escaping och CSV-formelinjektion.
- Filhantering och beroenden.
- Risker för felaktig eller osäker hantering av CVE-information.

Resultatet ska redovisa granskade områden, identifierade risker, allvarlighetsgrad och rekommenderade åtgärder.

### 2. test-verification

**Plats:** `skills/test-verification/SKILL.md`

Används vid funktionella ändringar och inför Pull Requests när det är relevant.

Hjälper agenten att:

- Identifiera vilka delar av koden som påverkas.
- Planera relevanta testfall.
- Verifiera API-hantering, filtrering och datumsättning.
- Testa CVSS-filtrering och sammanslagning av CVE-information.
- Kontrollera CSV- och HTML-rapportering.
- Verifiera plattformsoberoende funktionalitet.

Resultatet ska redovisa vilka tester som faktiskt körts, använda kommandon och resultat. Planerade tester får aldrig presenteras som genomförda.

## Användning

Agenten ska läsa respektive `SKILL.md` innan den tillämpar en skill.

Skillsen kan användas separat eller tillsammans:

| Arbetsuppgift | Rekommenderad skill |
|---|---|
| Säkerhetsrelaterad kodändring | security-review |
| Ny eller ändrad funktionalitet | test-verification |
| Ändring som påverkar säkerhet och funktionalitet | Båda |
| Inför Pull Request | Båda när relevanta |

## Begränsningar

Skills är instruktioner för AI-agentens arbetssätt. De är inte fristående säkerhetsverktyg eller automatiserade testprogram.

De:

- Kör inte automatiskt tester vid varje commit.
- Garanterar inte att alla säkerhetsproblem upptäcks.
- Ändrar inte kod utan att agenten får instruktion att göra det.
- Ersätter inte automatiserade tester eller manuell kodgranskning.

## Redovisning i Pull Requests

När en skill har tillämpats ska Pull Requesten redovisa:

- Vilka skills som har använts.
- Vilka områden som granskats.
- Vilka tester som faktiskt körts.
- Resultat och eventuella begränsningar.

Om en skill inte är relevant ska även det framgå.

Se `.github/pull_request_template.md` för projektets PR-mall.

---

**Målet:** Återanvändbara och konsekventa arbetsmetoder som förbättrar kvaliteten och säkerheten i vulnHarvester utan att ge AI-agenten obegränsad frihet.