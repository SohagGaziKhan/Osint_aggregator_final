const axios = require("axios");
const dns = require("dns").promises;
const crypto = require("crypto");
const { pool } = require("./util");

const TAKEOVER = {
  "github.io": "GitHub Pages", "herokuapp.com": "Heroku", "s3.amazonaws.com": "AWS S3",
  "azurewebsites.net": "Azure App Service", "cloudapp.net": "Azure", "trafficmanager.net": "Azure Traffic Manager",
  "myshopify.com": "Shopify", "ghost.io": "Ghost", "readme.io": "Readme", "surge.sh": "Surge",
  "pantheonsite.io": "Pantheon", "bitbucket.io": "Bitbucket", "netlify.app": "Netlify",
};

async function certSpotterIssuances(domain) {
  const rows = [];
  let after = null;
  for (let page = 0; page < 20; page++) {
    const params = { domain, include_subdomains: true, expand: 'dns_names' };
    if (after) params.after = after;
    const response = await axios.get('https://api.certspotter.com/v1/issuances', {
      params,
      timeout: 20000,
      headers: process.env.CERTSPOTTER_API_TOKEN ? { Authorization: `Bearer ${process.env.CERTSPOTTER_API_TOKEN}` } : {},
    });
    const pageRows = Array.isArray(response.data) ? response.data : [];
    rows.push(...pageRows);
    if (!pageRows.length || pageRows.length < 1) break;
    const next = pageRows[pageRows.length - 1] && pageRows[pageRows.length - 1].id;
    if (!next || next === after) break;
    after = next;
  }
  return rows;
}

async function detectWildcard(domain) {
  const probe = `${crypto.randomBytes(8).toString("hex")}.${domain}`;
  try { return { detected: true, ips: await dns.resolve4(probe), probe }; }
  catch { return { detected: false, ips: [], probe }; }
}

/** Passive subdomain discovery: crt.sh (CT logs) + AlienVault OTX + Anubis. All free, no key, nothing sent to target. */
async function findSubdomainsDetailed(domain) {
  const get = (url) => axios.get(url, { timeout: 20000 }).then((r) => r.data);
  const tasks = [
    get(`https://crt.sh/?q=%25.${domain}&output=json`),
    get(`https://otx.alienvault.com/api/v1/indicators/domain/${domain}/passive_dns`),
    get(`https://jldc.me/anubis/subdomains/${domain}`),
  ];
  if (process.env.CERTSPOTTER_API_TOKEN || process.env.CERTSPOTTER_ENABLED === 'true') tasks.push(certSpotterIssuances(domain));
  const [ct, otx, anubis, certspotter] = await Promise.allSettled(tasks);
  const src = {};
  const mk = (label) => (n) => {
    n = String(n || "").trim().toLowerCase().replace(/\.$/, "");
    if (n && !n.includes("*") && (n === domain || n.endsWith("." + domain))) (src[n] = src[n] || new Set()).add(label);
  };
  if (ct.status === "fulfilled" && Array.isArray(ct.value)) ct.value.forEach((e) => String(e.name_value || "").split("\n").forEach(mk("crt.sh")));
  if (otx.status === "fulfilled") (otx.value.passive_dns || []).forEach((e) => mk("AlienVault OTX")(e.hostname));
  if (anubis.status === "fulfilled" && Array.isArray(anubis.value)) anubis.value.forEach(mk("Anubis"));
  if (certspotter && certspotter.status === "fulfilled" && Array.isArray(certspotter.value)) certspotter.value.forEach((e) => (e.dns_names || []).forEach((name) => mk("Cert Spotter")(name)));
  const providers = { "crt.sh": ct.status, "AlienVault OTX": otx.status, Anubis: anubis.status, ...(certspotter ? { "Cert Spotter": certspotter.status } : {}) };
  const XT = require("./externalTools"), SE = require("./softinzaEngine"), ext = await XT.runEnabled(domain);
  for (const x of ext) { providers[x.label || x.id] = x.status; x.names.forEach(mk(x.label)); }
  const usable = ext.some((x) => x.status.startsWith("ok") && (x.names.length || x.emails.length)), em = SE.mode();
  if (em === "always" || (em === "auto" && !usable)) { // external tools missing, blocked, failed or empty -> SoftInza's own engine
    const eng = await SE.run(domain, ext.length ? "external tools unavailable, blocked or returned nothing" : "no external tools enabled");
    XT.addResult(domain, eng); providers[eng.label] = eng.status; eng.perSource.forEach((p) => p.names.forEach(mk(p.label)));
  }
  const names = Object.keys(src).sort();
  const primary = [ct, otx, anubis];
  if (!names.length && primary.every((x) => x.status === "rejected") && !Object.values(providers).some((v) => v === "ok" || String(v).startsWith("ok"))) throw new Error("all subdomain sources unavailable (crt.sh, AlienVault OTX, Anubis)");
  return { names, sources: Object.fromEntries(names.map((n) => [n, [...src[n]]])), providers, fallback: { enabled: true, primary: "crt.sh", alternatives: ["Cert Spotter", "AlienVault OTX", "Anubis", "SoftInza Engine"], certSpotterConfigured: Boolean(process.env.CERTSPOTTER_API_TOKEN || process.env.CERTSPOTTER_ENABLED === 'true') }, wildcard: await detectWildcard(domain), collectedAt: new Date().toISOString() };
}
const findSubdomains = async (domain) => (await findSubdomainsDetailed(domain)).names;

/** Passive DNS check per subdomain: A/AAAA answers, CNAME, and dangling-CNAME hints. */
async function inspect(name, wildcard = { ips: [] }) {
  const o = { name, live: false, wildcardOnly: false, ips: [], ipv6: [], cname: null, takeover: null, resolutionChecked: true, recordTypes: [] };
  try { o.cname = (await dns.resolveCname(name))[0] || null; } catch {}
  try { o.ips = await dns.resolve4(name); o.live = true; } catch {}
  try { o.ipv6 = await dns.resolve6(name); } catch {}
  if (o.ips.length) o.recordTypes.push("A");
  if (o.ipv6.length) o.recordTypes.push("AAAA");
  if (o.cname) o.recordTypes.push("CNAME");
  o.wildcardOnly = o.ips.length > 0 && wildcard.ips.length > 0 && o.ips.every(ip => wildcard.ips.includes(ip)) && wildcard.ips.every(ip => o.ips.includes(ip));
  if (o.cname && !o.live && !o.ipv6.length) {
    let dangling = false;
    try { await dns.resolve(o.cname); } catch (e) { dangling = e.code === "ENOTFOUND"; }
    const svc = Object.keys(TAKEOVER).find((s) => o.cname.endsWith(s));
    if (svc) o.takeover = `possible ${TAKEOVER[svc]} dangling CNAME (${o.cname})`;
    else if (dangling) o.takeover = `dangling CNAME → ${o.cname}`;
  }
  return o;
}

async function checkSubdomains(names, options = {}) {
  return pool(names.slice(0, 150), 20, name => inspect(name, options.wildcard));
}
module.exports = { findSubdomains, findSubdomainsDetailed, checkSubdomains, detectWildcard, certSpotterIssuances };
