# SoftInza source research and availability matrix

Research completed 29 December 2026. This document records the official provider documentation used for implementation decisions. A source marked optional is never represented as a successful result when its credential is absent.

| Area | Provider | Official documentation | Access / pagination | Decision |
|---|---|---|---|---|
| Certificate Transparency | crt.sh | https://crt.sh/ | Public JSON query; response is retained and domain-filtered | Active primary CT source |
| Certificate Transparency | SSLMate Cert Spotter CT Search API v1 | https://sslmate.com/help/reference/ct_search_api_v1 | `GET /v1/issuances?domain=`; subsequent pages use `after`; token is optional for limited unauthenticated use | Optional fallback adapter, enabled with `CERTSPOTTER_API_TOKEN` or `CERTSPOTTER_ENABLED=true` |
| DNS | Google Public DNS | https://developers.google.com/speed/public-dns/docs/doh/json | JSON DoH `/resolve`; `name`, `type`, `do`, `cd`; response contains status, answers and DNSSEC AD flag | Active resolver |
| DNS | Cloudflare 1.1.1.1 | https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/ | JSON DoH `/dns-query` with `Accept: application/dns-json` | Active independent resolver |
| Historical | Internet Archive | https://web.archive.org/cdx/search/cdx | CDX timestamps, original URL, status and digest; pagination/limits are recorded | Active |
| Vulnerability | NVD | https://nvd.nist.gov/developers/vulnerabilities | CVE API 2.0 supports `cpeName`, `startIndex`, `resultsPerPage`, and `totalResults` | Active when CPE evidence exists |
| Vulnerability | OSV | https://osv.dev/docs/ | `POST /v1/query` by package and exact version | Active only for detected versions; no version means no match |
| Vulnerability | CISA KEV | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | Public catalog feed | Active |
| Search | Google Custom Search JSON API | https://developers.google.com/custom-search/v1/overview | Requires API key and `cx`; Google currently says the API is closed to new customers and existing customers transition by 2027 | Not a default dependency; generated dorks remain clearly marked as not executed |
| Search | Bing Search API | https://learn.microsoft.com/en-us/lifecycle/announcements/bing-search-api-retirement | Microsoft states Bing Search APIs retired 11 August 2025 | Not implemented |
| Threat | OpenPhish / URLhaus | https://openphish.com/ and https://urlhaus.abuse.ch/api/ | Public feed/API availability varies; key-gated URLhaus calls are marked unavailable when unconfigured | Active with explicit source status |
| Fingerprinting | Website HTTP/HTML | Target URL plus standard HTTP response | No invented version; evidence is a header, HTML, script path, cookie or metadata observation | Active |

## Collection decisions

- Search URLs are not search results. The application never labels a generated Google dork as executed data.
- Certificate names are kept even when the host currently has no DNS answer. DNS status is a separate field.
- DoH results retain resolver, HTTP status, DNS status, DNSSEC validation flag, answers and duration.
- NVD/OSV results are potential matches unless an exact product/version or CPE supports the match.
- Provider failure is represented in collector events and source diagnostics; it is not converted into an empty successful finding.
- No credential, private data, CAPTCHA bypass, active exploitation or default zone-transfer check is implemented.

## Known limitations

- crt.sh is public but does not provide a universal completeness guarantee; Cert Spotter is optional and may be rate-limited without an account.
- Google/Bing search APIs are not assumed to be available to new users in 2026, so search coverage is limited to generated, user-opened queries unless a supported provider is configured.
- This project currently persists investigations in SQLite. MongoDB collections from the supplied architecture prompt are not claimed as implemented.
- The crawler is bounded and same-host scoped; JavaScript-only pages may expose less data without an explicit rendering worker.
