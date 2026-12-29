# SoftInZa OSINT Engine Audit

This audit describes the current production code path. A module is marked **Completed** only when the collector returns data; unavailable public sources remain visible as `Unavailable`, `Failed`, `Not Found`, or `Not Assessable`. No fixture is used as a live investigation result.

| # | Module | Backend implementation | Public source / endpoint | Auth | Current result contract | Limitation |
|---:|---|---|---|---|---|---|
| 1 | Domain Intelligence | `rdapModule`, `whoisModule`, `dnsModule` | RDAP, registrar WHOIS, native DNS, Google Public DNS DoH, Cloudflare DoH | None | Registration fields, status, NS, DNSSEC, resolver status and DNS records | Privacy-protected registrant fields are not invented |
| 2 | Subdomain Intelligence | `subdomainModule`, optional `softinzaEngine` | crt.sh, optional paginated Cert Spotter v1, AlienVault OTX, Anubis, optional external tools | Cert Spotter token optional | Deduplicated names, source attribution, A/AAAA/CNAME resolution, wildcard/fallback status | Discovery is not proof that a host is currently active; DNS checks are bounded |
| 3 | Email / FQDN Intelligence | Website/profile extraction and optional external tools | Target homepage/public pages, HTML, mailto, structured data | None / opt-in tools | Normalized public contacts with website context | Only publicly observed contacts are returned |
| 4 | Social Intelligence | `profileModule`, GitHub enrichment | Website links, JSON-LD, public GitHub API | None | Profile URL, platform, reachability/confidence | Potential matches remain unverified |
| 5 | Historical Intelligence | `waybackModule`, `historyModule` | Internet Archive CDX | None | Snapshots, archived URLs and scan-to-scan changes | Missing snapshots are unknown, not fabricated |
| 6 | SSL & Security | `securityModule` | Node TLS, HTTP headers, public DNS | None | Certificate, SAN, protocol, headers, HSTS/CSP/CAA observations | No unsupported aggregate security score or exploitation claim |
| 7 | Technology Intelligence | `websiteModule`, `passiveIntelligence` | HTTP headers, HTML metadata, script/CSS fingerprints | None | Technology and supporting fingerprint evidence | Unknown versions remain unknown |
| 8 | Search & Dorks | `dorkModule` | Generated domain-scoped operators | None | Query list and source limitation | Search providers are not scraped; links are user-triggered |
| 9 | OWASP Mapping | `owaspIntelligence` | OWASP Top 10:2025 taxonomy | None | Evidence-backed observations or Not Assessable | Passive collection cannot establish application vulnerabilities |
| 10 | DNS Security | `dnsModule`, `securityModule`, `passiveIntelligence` | DNSSEC, CAA, NS, MX, SPF, DMARC, TXT | None | Defensive configuration observations | Zone transfer and attack testing are disabled |
| 11 | CVE Intelligence | `ipIntelModule`, `kevModule`, `vulnerabilitySources`, `passiveIntelligence` | Shodan InternetDB, CISA KEV, NVD CVE API 2.0, OSV query API | None | Potential CVE matches with source, severity, URL, confidence and limitation | NVD/OSV matches require exact product/version evidence; no version means no confirmed match |
| 12 | Relationship Graph | `enrichModule.graph` | Derived only from collected report entities | None | Source-labelled nodes and edges | Unsupported assumptions are not converted into edges |
| 13 | Google Dorking | `dorkModule` + workspace link builder | Google operator links | None | Separate generated query interface | CAPTCHA/access restrictions are not bypassed |
| 14 | Threat Intelligence | `threatModule`, `kevModule` | OpenPhish, URLhaus when configured, CISA KEV | URLhaus optional key | Relevant public feed matches and timestamps | Shared hosting alone never marks a domain malicious |
| 15 | Evidence | `moduleResults`, `scanLog`, `evidence_log` | All collector outcomes | Account required for persistence | Evidence ID, investigation ID, source, time, method, raw reference, normalized value | Guest evidence is session-only and is not persisted |
| 16 | Report Engine | `reportModel`, `reportExport` | Persisted investigation report | Account required for saved exports | PDF, DOCX, HTML and JSON with coverage/failures/limitations and source diagnostics | Reports reflect collection coverage; they do not claim internet-wide completeness |

## Shared execution and API contract

Every fresh domain investigation is orchestrated by `lib/recon.js`. Collectors run concurrently through `lib/collectorAdapter.js`; retries, timeouts and circuit-breaker skips are isolated per collector. One failed source does not discard other source results.

Each report contains `modules[]` with this shape:

```json
{
  "module": "domain",
  "status": "Completed",
  "source": [{ "name": "ICANN RDAP", "url": "https://rdap.org/" }],
  "collectedAt": "actual-ISO-timestamp",
  "results": {},
  "count": 1,
  "errors": [],
  "coverage": {},
  "confidence": "evidence-based"
}
```

Supported states are `Pending`, `Running`, `Completed`, `Partial`, `Failed`, `Unavailable`, `Not Found`, and `Not Assessable`.

Authenticated read APIs:

- `GET /api/investigations/:id/modules`
- `GET /api/investigations/:id/status`
- `GET /api/investigations/:id/:module`
- `GET /api/investigations/:id/evidence?limit=50&offset=0`
- `GET /api/investigations/:id/diagnostics`
- `GET /api/source-registry`

Each collector also records a diagnostics row in `report.sourceDiagnostics` and `report.execution.diagnostics` with provider, request URL (never credentials), request timestamp, duration, HTTP status when available, pagination count, raw/parsed/rejected/duplicate/validated/persisted counts, and a classified failure reason when collection fails. These counters are intentionally conservative when a provider does not expose response metadata; they are not fabricated source totals.

## Verification status

Automated unit, contract, export and security tests pass in the repository test environment. Live third-party availability depends on network access, provider quotas and optional environment credentials; the application reports those conditions instead of converting them into fake success.
