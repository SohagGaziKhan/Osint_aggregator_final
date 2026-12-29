const { safe } = require("./util");
const sourceStarts = new Map();
const REQUEST_URLS = {
  WHOIS: 'whois://registrar', RDAP: 'https://rdap.org/', Subdomains: 'https://crt.sh/; https://api.certspotter.com/v1/issuances; https://otx.alienvault.com/',
  Website: 'https://target-domain/', 'Google Public DNS': 'https://dns.google/resolve', 'Cloudflare DNS': 'https://cloudflare-dns.com/dns-query',
  Wayback: 'https://web.archive.org/cdx/search/cdx', 'CVE sources': 'https://services.nvd.nist.gov/rest/json/cves/2.0; https://api.osv.dev/v1/query', 'CISA KEV': 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
};

async function throttleSource(id) {
  const interval = Math.min(30000, Math.max(0, Number(process.env.SOURCE_MIN_INTERVAL_MS) || 0));
  if (!interval) return;
  const wait = interval - (Date.now() - (sourceStarts.get(id) || 0));
  if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait));
  sourceStarts.set(id, Date.now());
}

function createCollector({ id, collect, retries = 1, timeoutMs = 60000, breaker = true }) {
  if (typeof id !== "string" || !id.trim()) throw new TypeError("Collector id is required.");
  if (typeof collect !== "function") throw new TypeError(`Collector ${id} needs a collect function.`);
  if (!Number.isInteger(retries) || retries < 0) throw new RangeError("Collector retries must be a non-negative integer.");
  if (!Number.isFinite(timeoutMs) || timeoutMs < 1) throw new RangeError("Collector timeout must be a positive number.");
  return Object.freeze({ id, collect, retries, timeoutMs, breaker: breaker !== false });
}

async function runCollector(adapter, input, { circuit, onSkip, onStart, onFinish } = {}) {
  const started = Date.now();
  if (adapter.breaker && circuit && circuit.guarded(adapter.id) && !circuit.allow(adapter.id)) {
    const error = `source unavailable: circuit open after ${circuit.failures(adapter.id)} failures in a row (retry in ${circuit.retryIn(adapter.id)}s)`;
    const result = { id: adapter.id, ok: false, skipped: true, attempts: 0, durationMs: 0, error, value: null, diagnostics: { provider: adapter.id, requestUrl: REQUEST_URLS[adapter.id] || null, status: 'skipped', failureReason: 'circuit-open', requestTimestamp: new Date().toISOString(), responseDurationMs: 0 } };
    if (onSkip) onSkip(result);
    return result;
  }

  if (onStart) onStart();
  let value, attempts = 0;
  for (let i = 0; i <= adapter.retries; i++) {
    attempts++;
    await throttleSource(adapter.id);
    let timer;
    value = await safe(Promise.race([
      Promise.resolve().then(() => adapter.collect(input)),
      new Promise((resolve) => { timer = setTimeout(() => resolve({ error: "timed out" }), adapter.timeoutMs); }),
    ]));
    clearTimeout(timer);
    if (!(value && value.error)) break;
  }

  const error = value && value.error ? String(value.error) : null;
  const explicit = value && value.__diagnostics && typeof value.__diagnostics === 'object' ? value.__diagnostics : {};
  const raw = Array.isArray(value) ? value.length : value && Array.isArray(value.results) ? value.results.length : value && Array.isArray(value.hosts) ? value.hosts.length : value && Array.isArray(value.names) ? value.names.length : value && typeof value === 'object' && !error ? 1 : 0;
  const result = { id: adapter.id, ok: !error, skipped: false, attempts, durationMs: Date.now() - started, error, value, diagnostics: { provider: adapter.id, requestUrl: REQUEST_URLS[adapter.id] || null, requestTimestamp: new Date(started).toISOString(), responseDurationMs: Date.now() - started, httpStatus: null, responseSize: null, paginationCount: 1, rawRecordCount: raw, parsedRecordCount: raw, rejectedRecordCount: 0, duplicateCount: 0, validatedRecordCount: raw, persistedRecordCount: 0, failureReason: error ? classifyFailure(error) : null, ...explicit } };
  if (adapter.breaker && circuit && circuit.guarded(adapter.id)) {
    if (result.ok) circuit.success(adapter.id);
    else if (circuit.countable(result.error)) circuit.failure(adapter.id);
  }
  if (onFinish) onFinish(result);
  return result;
}

function classifyFailure(error) {
  const text = String(error || '');
  if (/429|rate.?limit/i.test(text)) return 'rate-limit';
  if (/timeout|ETIMEDOUT/i.test(text)) return 'timeout';
  if (/401|403|auth|credential/i.test(text)) return 'authentication-or-permission';
  if (/parse|JSON|syntax/i.test(text)) return 'parsing';
  if (/ENOTFOUND|ECONN|unavailable/i.test(text)) return 'unavailable';
  return 'error';
}

module.exports = { createCollector, runCollector };
