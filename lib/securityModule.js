const axios = require("axios");
const tls = require("tls");
const dns = require("dns").promises;

const HEADERS = [
  ["strict-transport-security", "HSTS"], ["content-security-policy", "CSP"],
  ["x-frame-options", "X-Frame-Options"], ["x-content-type-options", "X-Content-Type-Options"],
  ["referrer-policy", "Referrer-Policy"], ["permissions-policy", "Permissions-Policy"],
];

/** Checks which common security headers the homepage sends. */
async function securityHeaders(url) {
  const r = await axios.get(url, {
    timeout: 10000, validateStatus: () => true, maxRedirects: 5,
    headers: { "User-Agent": "Mozilla/5.0 (compatible; OSINTAggregatorBot/2.0)" },
  });
  const checks = HEADERS.map(([k, header]) => ({ header, present: !!r.headers[k] }));
  return {
    score: `${checks.filter((c) => c.present).length}/${checks.length}`,
    checks,
    cookies: [].concat(r.headers["set-cookie"] || []).map((c) => ({ name: c.split("=")[0], secure: /;\s*secure/i.test(c), httpOnly: /;\s*httponly/i.test(c), sameSite: (c.match(/;\s*samesite=(\w+)/i) || [])[1] || null })),
    leaks: ["server", "x-powered-by"].filter((k) => r.headers[k]).map((k) => `${k}: ${r.headers[k]}`),
  };
}

/** Reads the TLS certificate presented on :443 (normal TLS handshake, no data sent). */
function sslInfo(domain) {
  return new Promise((resolve, reject) => {
    const s = tls.connect({ lookup: require("./safeHttp").lookup, host: domain, port: 443, servername: domain, rejectUnauthorized: false, timeout: 8000 }, () => {
      const c = s.getPeerCertificate();
      resolve({
        subject: c.subject?.CN || null,
        issuer: c.issuer?.O || c.issuer?.CN || null,
        validFrom: c.valid_from, validTo: c.valid_to,
        daysLeft: Math.floor((new Date(c.valid_to) - Date.now()) / 864e5),
        san: (c.subjectaltname || "").split(", ").map((x) => x.replace("DNS:", "")).filter(Boolean).slice(0, 30),
        protocol: s.getProtocol(), trusted: s.authorized,
      });
      s.end();
    });
    s.on("error", reject);
    s.on("timeout", () => { s.destroy(); reject(new Error("TLS connection timed out")); });
  });
}

/** Only "no such record/name" is a real negative answer. Timeouts, refused or SERVFAIL mean we do not know, so we throw
 *  and the collector is reported as failed instead of fabricating "No SPF / No DMARC / No CAA". */
const NEGATIVE = new Set(["ENODATA", "ENOTFOUND", "NODATA", "NXDOMAIN"]);
// ENOTFOUND is ambiguous (NXDOMAIN vs. resolver unreachable), so it only counts as a negative if the domain's own NS records resolve.
async function dnsOrNone(fn, empty, domain) {
  try { return await fn(); }
  catch (e) {
    const code = e && e.code;
    if (code === "ENODATA" || code === "NODATA") return empty;
    if (NEGATIVE.has(code) && domain) { try { await dns.resolveNs(domain); return empty; } catch { /* DNS itself is not answering */ } }
    throw new Error("DNS lookup failed (" + (code || (e && e.message)) + ")");
  }
}

/** SPF + DMARC from public DNS TXT records. */
async function emailAuth(domain) {
  const txt = async (n) => dnsOrNone(() => dns.resolveTxt(n), [], domain).then((a) => a.map((x) => x.join("")));
  const spf = (await txt(domain)).find((t) => /^v=spf1/i.test(t)) || null;
  const dmarc = (await txt(`_dmarc.${domain}`)).find((t) => /^v=DMARC1/i.test(t)) || null;
  return {
    spf,
    spfPolicy: spf ? (spf.match(/([-~?+]all)\b/) || [])[1] || "no 'all' mechanism" : null,
    dmarc,
    dmarcPolicy: dmarc ? (dmarc.match(/;\s*p=(\w+)/i) || [])[1] || null : null,
  };
}

const DKIM = ["default", "google", "selector1", "selector2", "k1", "s1", "s2", "mail", "dkim", "smtp"];
/** CAA, MTA-STS and common DKIM selectors, all from public DNS. */
async function dnsHardening(domain) {
  const caa = (await dnsOrNone(() => dns.resolveCaa(domain), [], domain)).map((x) => `${x.issue || x.issuewild || x.iodef || ""}`);
  const txt = async (n) => (await dnsOrNone(() => dns.resolveTxt(n), [], domain)).length;
  const mtaSts = (await txt(`_mta-sts.${domain}`)) > 0;
  const dkim = [];
  await Promise.all(DKIM.map(async (sel) => { if ((await txt(`${sel}._domainkey.${domain}`)) > 0) dkim.push(sel); }));
  return { caa, mtaSts, dkim };
}

/** /.well-known/security.txt (the target's own published vulnerability-contact file). */
async function securityTxt(baseUrl) {
  const r = await axios.get(`${baseUrl}/.well-known/security.txt`, { timeout: 8000, validateStatus: () => true });
  const found = r.status === 200 && /contact:/i.test(String(r.data));
  return { found, contact: found ? (String(r.data).match(/contact:\s*(.+)/i) || [])[1].trim() : null };
}
module.exports = { securityHeaders, sslInfo, emailAuth, dnsHardening, securityTxt };
