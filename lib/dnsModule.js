const dns = require("dns").promises;
const axios = require("axios");
// Common public records used by the DNS, mail-security and infrastructure engines.
// Unsupported record types are returned as null by design; that is different from an invented empty answer.
const RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "CAA", "DS", "DNSKEY", "HTTPS", "SVCB", "SRV", "NAPTR"];

/** Resolves common DNS record types in parallel. Missing/failed types -> null. */
async function resolveDoH(domain, resolver, type) {
  const started = Date.now();
  try {
    const response = await axios.get(resolver.url, { params: { name: domain, type, do: 'true', cd: 'false' }, headers: { Accept: 'application/dns-json' }, timeout: 8000 });
    const body = response.data || {};
    return { resolver: resolver.name, type, httpStatus: response.status, dnsStatus: body.Status, dnssecValidated: body.AD === true, answers: (body.Answer || []).filter((x) => x.type === resolver.types[type]).map((x) => x.data), durationMs: Date.now() - started };
  } catch (error) { return { resolver: resolver.name, type, httpStatus: error.response && error.response.status || null, dnsStatus: null, answers: [], durationMs: Date.now() - started, error: error.message }; }
}

async function resolveDnsRecords(domain) {
  const entries = await Promise.all(
    RECORD_TYPES.map(async (t) => {
      try { return [t, await dns.resolve(domain, t)]; } catch { return [t, null]; }
    })
  );
  if (process.env.DNS_DOH_ENABLED === '0') return Object.fromEntries(entries);
  const resolvers = [
    { name: "Google Public DNS DoH", url: "https://dns.google/resolve", types: { A: 1, AAAA: 28, MX: 15, NS: 2, TXT: 16, SOA: 6, CNAME: 5, CAA: 257, DS: 43, DNSKEY: 48, HTTPS: 65, SVCB: 64, SRV: 33, NAPTR: 35 } },
    { name: "Cloudflare 1.1.1.1 DoH", url: "https://cloudflare-dns.com/dns-query", types: { A: 1, AAAA: 28, MX: 15, NS: 2, TXT: 16, SOA: 6, CNAME: 5, CAA: 257, DS: 43, DNSKEY: 48, HTTPS: 65, SVCB: 64, SRV: 33, NAPTR: 35 } },
  ];
  const doh = await Promise.all(resolvers.flatMap((resolver) => RECORD_TYPES.map((type) => resolveDoH(domain, resolver, type))));
  const resolverResults = Object.fromEntries(resolvers.map((resolver) => [resolver.name, doh.filter((row) => row.resolver === resolver.name)]));
  return { ...Object.fromEntries(entries), resolverResults };
}
module.exports = { resolveDnsRecords, resolveDoH };
