const axios = require("axios"), dns = require("dns").promises, net = require("net");
const { safe } = require("./util");
const { ipInfo } = require("./ipIntelModule");
const { getKev } = require("./kevModule");
const { summarize } = require("./riskModule");
const { isPrivateIp } = require("./recon");
const bad = (m) => Object.assign(new Error(m), { status: 400 });

let feed = null, at = 0;
/** abuse.ch Feodo Tracker: IPs of known botnet command-and-control servers (free, no key). */
async function feodoList() {
  if (!feed || Date.now() - at > 36e5) {
    const r = await axios.get("https://feodotracker.abuse.ch/downloads/ipblocklist.txt", { timeout: 20000, responseType: "text" });
    feed = new Set(String(r.data).split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"))); at = Date.now();
  }
  return feed;
}
async function geo(ip) {
  const r = await axios.get(`https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource=${encodeURIComponent(ip)}`, { timeout: 10000 });
  const l = ((((r.data || {}).data || {}).located_resources || []).flatMap((x) => x.locations || [])[0]) || {};
  return { country: l.country || null, city: l.city || null };
}

/** IP lookup: ASN/prefix, location, reverse DNS, open ports/CVEs (unverified), CISA KEV and botnet-C2 list match. */
async function ipScan(raw) {
  const ip = String(raw || "").trim();
  if (!net.isIP(ip) || isPrivateIp(ip)) throw bad("Enter a valid public IPv4 or IPv6 address.");
  const [info, g, ptr, kev, feodo] = await Promise.all([safe(ipInfo(ip)), safe(geo(ip)), safe(dns.reverse(ip)), safe(getKev()), safe(feodoList())]);
  const good = info && !info.error;
  const exploited = good && kev instanceof Set ? info.vulns.filter((v) => kev.has(v)) : [];
  const at0 = new Date().toISOString(), listed = feodo instanceof Set ? feodo.has(ip) : null;
  const risk = summarize({ generatedAt: at0, ipIntel: good ? [info] : [] }, exploited);
  if (listed) { risk.findings.unshift({ sev: "high", msg: "IP is on the Feodo Tracker botnet command-and-control blocklist", source: "abuse.ch Feodo Tracker", confidence: "High", verified: true, remediation: "Treat the host as malicious or compromised: block it, and if it is yours, isolate and investigate it.", at: at0 }); risk.level = "High"; }
  const row = (module, source, confidence, o) => ({ module, source, confidence, at: at0, status: !o || o.error ? `failed (${(o && o.error) || "no data"})` : "ok" });
  return { ip, generatedAt: at0, ptr: Array.isArray(ptr) ? ptr : [], geo: g && !g.error ? g : null, network: good ? info : null, exploitedCves: exploited, feodoListed: listed, risk,
    evidence: [row("Network (ASN, prefix)", "RIPEstat", "High", info), row("Location", "RIPEstat MaxMind GeoLite (approximate)", "Medium", g), row("Ports and CVEs", "Shodan InternetDB (unverified)", "Medium", info), row("Exploited CVEs", "CISA KEV", "High", kev instanceof Set ? {} : kev), row("Botnet C2 list", "abuse.ch Feodo Tracker", "High", feodo instanceof Set ? {} : feodo)] };
}
module.exports = { ipScan };
