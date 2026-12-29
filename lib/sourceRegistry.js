// Public source inventory. Credentials are deliberately represented as environment
// variable names only; this module is safe to expose to an authenticated UI.
const SOURCES = [
  ['rdap', 'ICANN RDAP', 'https://rdap.org/', 'none'],
  ['whois', 'WHOIS servers', 'whois://registrar', 'none'],
  ['dns', 'Node public DNS resolver', 'dns://system-resolver', 'none'],
  ['crt', 'crt.sh Certificate Transparency', 'https://crt.sh/', 'none'],
  ['certspotter', 'SSLMate Cert Spotter CT Search API v1', 'https://api.certspotter.com/v1/issuances', 'CERTSPOTTER_API_TOKEN (optional)'],
  ['otx', 'AlienVault OTX passive DNS', 'https://otx.alienvault.com/api/v1/', 'none'],
  ['anubis', 'Anubis passive subdomains', 'https://jldc.me/anubis/', 'none'],
  ['website', 'Target public website', 'https://target-domain/', 'none'],
  ['wayback', 'Internet Archive CDX', 'https://web.archive.org/cdx/search/cdx', 'none'],
  ['ripe', 'RIPEstat', 'https://stat.ripe.net/data/', 'none'],
  ['internetdb', 'Shodan InternetDB', 'https://internetdb.shodan.io/', 'none'],
  ['kev', 'CISA KEV Catalog', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', 'none'],
  ['nvd', 'NIST National Vulnerability Database', 'https://services.nvd.nist.gov/rest/json/cves/2.0', 'none'],
  ['osv', 'Open Source Vulnerabilities', 'https://api.osv.dev/v1/query', 'none'],
  ['threat', 'OpenPhish / URLhaus', 'https://openphish.com/feed.txt', 'URLHAUS_API_KEY (optional)'],
  ['github', 'GitHub public API', 'https://api.github.com/', 'none'],
  ['wikidata', 'Wikidata', 'https://www.wikidata.org/w/api.php', 'none'],
  ['external-tools', 'Opt-in passive command-line tools', 'local executable', 'EXTERNAL_TOOLS'],
];

function list() {
  return SOURCES.map(([id, provider, endpoint, auth]) => {
    const envName = auth.replace(/\s*\(optional\)$/, '');
    const configured = auth === 'none' || Boolean(process.env[envName]);
    return { id, provider, endpoint, auth, rateLimit: null, quota: null, timeoutMs: Number(process.env.COLLECTOR_TIMEOUT_MS) || 60000, status: configured ? 'configured' : 'not configured' };
  });
}

module.exports = { SOURCES, list };
