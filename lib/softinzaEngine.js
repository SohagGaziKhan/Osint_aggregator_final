// SoftInza built-in engine: a fallback passive collector that needs no external program.
// It does NOT scrape Google/Bing and never tries to bypass CAPTCHAs, rate limits or blocks. A refused source is simply reported as such.
// Sources are free public APIs; nothing is sent to the target. Output is untrusted text: only names under the target are kept.
const axios = require("axios"), { extract } = require("./externalTools");
const O = { timeout: 20000, maxContentLength: 5 * 1024 * 1024, headers: { "User-Agent": "SoftInzaOSINT (passive public-data research)" } };
const SOURCES = [
  ["CertSpotter", (d) => axios.get("https://api.certspotter.com/v1/issuances", { ...O, params: { domain: d, include_subdomains: "true", expand: "dns_names" } })],
  ["HackerTarget", (d) => axios.get("https://api.hackertarget.com/hostsearch/", { ...O, params: { q: d }, responseType: "text" })],
  ["urlscan.io", (d) => axios.get("https://urlscan.io/api/v1/search/", { ...O, params: { q: "domain:" + d, size: 100 } })],
  ["Wayback hosts", (d) => axios.get("https://web.archive.org/cdx/search/cdx", { ...O, timeout: 25000, params: { url: "*." + d, output: "json", fl: "original", collapse: "urlkey", limit: 2000 } })],
];
async function one([label, fn], domain) {
  const BK = require("./breaker"), key = "engine:" + label;
  if (!BK.allow(key)) return { label, status: `circuit open (retry in ${BK.retryIn(key)}s)`, names: [] };
  try {
    const r = await fn(domain), text = typeof r.data === "string" ? r.data : JSON.stringify(r.data);
    if (/api count exceeded|limit reached|too many requests/i.test(text.slice(0, 300))) { BK.failure(key); return { label, status: "rate limited", names: [] }; }
    const names = extract(text, domain).hosts; BK.success(key); return { label, status: names.length ? "ok" : "no data", names };
  } catch (e) {
    const c = e.response && e.response.status; if (c !== 404) BK.failure(key);
    return { label, status: c === 429 ? "rate limited" : c === 403 ? "blocked (403)" : "unavailable (" + String(c || e.code || e.message).slice(0, 40) + ")", names: [] };
  }
}
async function run(domain, reason) {
  const rs = await Promise.all(SOURCES.map((s) => one(s, domain))), okc = rs.filter((r) => r.status === "ok").length;
  return { id: "softinza", label: "SoftInza Engine", status: okc ? "ok" + (okc < rs.length ? " (some sources unavailable)" : "") : "failed", names: [...new Set(rs.flatMap((r) => r.names))], emails: [],
    perSource: rs.map((r) => ({ label: "SoftInza Engine · " + r.label, names: r.names })), detail: rs.map((r) => `${r.label}: ${r.status}${r.names.length ? " (" + r.names.length + ")" : ""}`), reason };
}
// SOFTINZA_ENGINE: auto (default) = run when no external tool produced a usable result; always; off.
const mode = () => { const m = String(process.env.SOFTINZA_ENGINE || "auto").toLowerCase(); return ["off", "auto", "always"].includes(m) ? m : "auto"; };
module.exports = { run, mode, SOURCES };
