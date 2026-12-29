// Normalize the persisted report into the contract consumed by every Scan Center tab.
// A missing value is never converted into a fabricated finding.
const STATES = new Set(['Pending', 'Running', 'Completed', 'Partial', 'Failed', 'Unavailable', 'Not Found', 'Not Assessable']);
const has = (v) => v !== null && v !== undefined && !(Array.isArray(v) && v.length === 0) && !(typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === 0);
const source = (name, url) => ({ name, url: url || null });
function state(value, assessable = true) {
  if (!assessable) return 'Not Assessable';
  if (value && value.error) return /unavailable|timeout|rate|blocked|circuit/i.test(String(value.error)) ? 'Unavailable' : 'Failed';
  if (!has(value)) return 'Not Found';
  return 'Completed';
}
function result(id, name, value, sources, opts = {}) {
  const status = opts.status || state(value, opts.assessable !== false);
  if (!STATES.has(status)) throw new Error(`Unknown module state: ${status}`);
  const errors = [];
  if (value && value.error) errors.push(String(value.error));
  if (Array.isArray(opts.errors)) errors.push(...opts.errors.map(String));
  return {
    module: id, name, status, source: sources,
    collectedAt: opts.collectedAt, results: opts.results === undefined ? (has(value) ? value : []) : opts.results,
    count: Number.isFinite(opts.count) ? opts.count : (Array.isArray(value) ? value.length : has(value) ? 1 : 0),
    errors: [...new Set(errors)], coverage: opts.coverage || {}, confidence: opts.confidence || (status === 'Completed' ? 'evidence-based' : 'unknown'),
    limitation: opts.limitation || null,
  };
}
function validateModuleResults(modules) {
  const errors = [];
  if (!Array.isArray(modules) || modules.length !== 16) errors.push(`expected 16 modules, received ${Array.isArray(modules) ? modules.length : 'non-array'}`);
  const seen = new Set();
  for (const [index, module] of (Array.isArray(modules) ? modules : []).entries()) {
    if (!module || typeof module !== 'object') { errors.push(`module ${index + 1} is not an object`); continue; }
    if (!module.module || seen.has(module.module)) errors.push(`module ${index + 1} has a missing or duplicate id`);
    seen.add(module.module);
    if (!module.name || !STATES.has(module.status)) errors.push(`module ${module.module || index + 1} has an invalid status or name`);
    if (!Array.isArray(module.source) || !module.source.every(s => s && s.name)) errors.push(`module ${module.module || index + 1} has invalid source metadata`);
    if (!Array.isArray(module.errors) || !Object.hasOwn(module, 'count') || !Object.hasOwn(module, 'coverage') || !Object.hasOwn(module, 'collectedAt')) errors.push(`module ${module.module || index + 1} is missing contract fields`);
  }
  return errors;
}
function buildModuleResults(r) {
  const at = r.generatedAt;
  const data = r || {}, subs = Array.isArray(data.subdomainStatus) ? data.subdomainStatus : [];
  const dorks = Array.isArray(data.googleDorks) ? data.googleDorks : [];
  const findings = data.risk && Array.isArray(data.risk.findings) ? data.risk.findings : [];
  const ev = Array.isArray(data.evidence) ? data.evidence : [];
  const row = (id) => ev.find((x) => String(x.module || '').toLowerCase().includes(id));
  const cveSourceRows = data.cveSources ? [...(data.cveSources.nvd || []), ...(data.cveSources.osv || [])] : [];
  const cveValue = data.cveSourcesError ? { error: data.cveSourcesError } : { indexMatches: data.cves || [], publicSources: cveSourceRows };
  return [
    result('domain', 'Domain Intelligence', data.rdap || data.whois, [source('ICANN RDAP', 'https://rdap.org/'), source('WHOIS servers'), source('Google Public DNS DoH', 'https://dns.google/resolve'), source('Cloudflare DNS-over-HTTPS', 'https://cloudflare-dns.com/dns-query')], { collectedAt: at, coverage: { dns: has(data.dns), dnsResolvers: data.dns && data.dns.resolverResults ? Object.keys(data.dns.resolverResults).length : 0, rdap: has(data.rdap), whois: has(data.whois) }, results: { rdap: data.rdap || null, whois: data.whois || null, dns: data.dns || null } }),
    result('subdomains', 'Subdomain Intelligence', data.subdomainsError ? { error: data.subdomainsError } : subs, [source('crt.sh', 'https://crt.sh/'), source('Cert Spotter', 'https://sslmate.com/ct_search_api/'), source('AlienVault OTX', 'https://otx.alienvault.com/'), source('Anubis', 'https://jldc.me/anubis/')], { collectedAt: at, results: subs, count: subs.length, coverage: { discovered: data.subdomainDiscoveredCount, checked: data.subdomainCheckedCount, wildcard: data.subdomainWildcard || null, fallback: data.subdomainFallback || null } }),
    result('contacts', 'Email / FQDN Intelligence', data.profile, [source('Target website')], { collectedAt: at, results: { profile: data.profile || null, externalEmails: data.externalEmails || [] }, count: (data.externalEmails || []).length + (data.profile && data.profile.company && data.profile.company.emails ? data.profile.company.emails.length : 0), coverage: { discoveryUrls: true } }),
    result('social', 'Social Intelligence', data.profile && data.profile.social, [source('Website navigation and public profiles')], { collectedAt: at, results: data.profile && data.profile.social || [], count: data.profile && data.profile.social ? data.profile.social.length : 0 }),
    result('historical', 'Historical Intelligence', data.wayback, [source('Internet Archive CDX', 'https://web.archive.org/cdx/search/cdx')], { collectedAt: at, results: { wayback: data.wayback || null, timeline: data.timeline || [], urls: data.waybackUrls || null }, count: data.wayback && data.wayback.total || 0 }),
    result('security', 'SSL & Security', data.ssl || data.securityHeaders, [source('TLS handshake'), source('Target HTTP response')], { collectedAt: at, results: { ssl: data.ssl || null, headers: data.securityHeaders || null, hardening: data.hardening || null }, coverage: { tls: has(data.ssl), headers: has(data.securityHeaders), dns: has(data.hardening) } }),
    result('technology', 'Technology Intelligence', data.technologies, [source('Target HTTP headers and HTML')], { collectedAt: at, results: data.technologies || [], count: (data.technologies || []).length }),
    result('search', 'Search & Dorks', dorks, [source('Generated query builder')], { collectedAt: at, results: dorks, count: dorks.length, limitation: 'No search provider was queried; this module only generates user-triggered links.' }),
    result('owasp', 'OWASP Mapping', data.owasp, [source('OWASP Top 10:2025', 'https://owasp.org/Top10/')], { collectedAt: at, status: data.owasp && data.owasp.length ? undefined : 'Not Assessable', results: data.owasp || [], count: (data.owasp || []).length, confidence: 'passive-only', limitation: 'Passive collection cannot establish application vulnerabilities.' }),
    result('dns-security', 'DNS Security', data.dnsSecurity, [source('Public DNS and mail policy records')], { collectedAt: at, results: data.dnsSecurity || [], count: (data.dnsSecurity || []).length, confidence: 'evidence-based/passive-only' }),
    result('cve', 'CVE Intelligence', cveValue, [source('Public IP intelligence and CISA KEV', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'), source('NVD', 'https://nvd.nist.gov/'), source('OSV', 'https://osv.dev/')], { collectedAt: at, results: cveValue, count: (data.cves || []).length + cveSourceRows.length, confidence: 'potential-match', limitation: 'A public index match does not prove installed version or exploitability.' }),
    result('graph', 'Relationship Graph', data.graph, [source('Derived from normalized investigation evidence')], { collectedAt: at, results: data.graph || { nodes: [], edges: [] }, count: data.graph && data.graph.edges ? data.graph.edges.length : 0 }),
    result('google-dorking', 'Google Dorking', dorks, [source('Generated Google operators')], { collectedAt: at, results: dorks, count: dorks.length, limitation: 'Queries are not executed by SoftInza and access restrictions are not bypassed.' }),
    result('threat', 'Threat Intelligence', data.threat, [source('OpenPhish / URLhaus / CISA KEV')], { collectedAt: at, results: data.threat || {}, count: data.threat && data.threat.openphish && data.threat.openphish.hits ? data.threat.openphish.hits.length : 0 }),
    result('evidence', 'Evidence', ev, [source('All collectors')], { collectedAt: at, results: ev, count: ev.length, coverage: { modules: ev.length, findings: findings.length } }),
    result('reports', 'Report Engine', { report: true }, [source('Persisted investigation report')], { collectedAt: at, results: { investigationId: data.investigationId, formats: ['PDF', 'DOCX', 'HTML', 'JSON'] }, count: 1, coverage: { findings: findings.length, evidence: ev.length, sourceFailures: ev.filter((x) => x.status !== 'ok').length } }),
  ].map((m) => ({ ...m, evidenceIds: m.module === 'evidence' ? ev.map((x) => x.evidenceId).filter(Boolean) : ev.filter((x) => String(x.module || '').toLowerCase().includes(m.module.replace('-', ' '))).map((x) => x.evidenceId).filter(Boolean) }));
}
module.exports = { STATES, buildModuleResults, validateModuleResults };
