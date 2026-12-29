const ok = (x) => x && !x.error;
const MAIL = [[/google|googlemail/i, "Google Workspace"], [/outlook|microsoft/i, "Microsoft 365"], [/zoho/i, "Zoho Mail"], [/proton/i, "Proton Mail"], [/mimecast/i, "Mimecast"], [/secureserver/i, "GoDaddy"], [/yandex/i, "Yandex"], [/mailgun/i, "Mailgun"], [/amazonses|amazonaws/i, "Amazon SES"]];
const HOST = [[/cloudflare/i, "Cloudflare"], [/amazon|aws/i, "AWS"], [/google/i, "Google Cloud"], [/microsoft|azure/i, "Microsoft Azure"], [/digitalocean/i, "DigitalOcean"], [/ovh/i, "OVH"], [/hetzner/i, "Hetzner"], [/akamai/i, "Akamai"], [/fastly/i, "Fastly"], [/linode/i, "Linode"], [/vultr|choopa/i, "Vultr"], [/namecheap/i, "Namecheap"], [/godaddy/i, "GoDaddy"]];
const uniq = (t, strs) => [...new Set(strs.flatMap((s) => t.filter(([re]) => re.test(s)).map((x) => x[1])))];

/** Hosting/CDN (from ASN holder names) and mail provider (from MX hosts). */
function classify(d, ips) {
  const mx = (d.MX || []).map((m) => m.exchange);
  return { mx, mailProviders: uniq(MAIL, mx), hosting: uniq(HOST, (Array.isArray(ips) ? ips : []).flatMap((i) => i.asns.map((a) => a.holder || ""))) };
}

function media(p) {
  if (!ok(p)) return { assets: [], reverse: [] };
  const m = p.metadata, assets = [["Logo", p.company.logo], ["Favicon", m.favicon], ["Open Graph image", m.ogImage]].filter((a) => a[1]).map(([type, url]) => ({ type, url }));
  const eng = [["Google Lens", "https://lens.google.com/uploadbyurl?url="], ["TinEye", "https://tineye.com/search?url="], ["Yandex", "https://yandex.com/images/search?rpt=imageview&url="]];
  return { assets, imageCount: m.images, imagesWithoutAlt: m.imagesNoAlt, reverse: assets.filter((a) => a.type !== "Favicon").flatMap((a) => eng.map(([engine, u]) => ({ asset: a.type, engine, url: u + encodeURIComponent(a.url) }))) };
}

function timeline(r) {
  const ev = [], add = (d, event, source) => { const t = new Date(d); if (d && !isNaN(t)) ev.push({ date: t.toISOString().slice(0, 10), event, source }); };
  const rd = ok(r.rdap) ? r.rdap : {};
  add(rd.created, "Domain registered", "RDAP"); add(rd.updated, "Registration last changed", "RDAP"); add(rd.expires, "Domain expires", "RDAP");
  if (ok(r.ssl)) { add(r.ssl.validFrom, "Current TLS certificate issued", "TLS handshake"); add(r.ssl.validTo, "Current TLS certificate expires", "TLS handshake"); }
  if (ok(r.wayback)) { if (r.wayback.first) add(r.wayback.first.date, "First archived snapshot", "Wayback CDX"); if (r.wayback.last) add(r.wayback.last.date, "Latest archived snapshot", "Wayback CDX"); }
  if (r.changes && !r.changes.first) add(r.changes.since, "Previous scan (baseline for diff)", "Local scan history");
  return ev.sort((a, b) => a.date.localeCompare(b.date));
}

/** Entity relationship graph: every edge carries its source. */
function graph(r) {
  const nodes = new Map(), edges = [];
  const n = (id, type) => { if (!nodes.has(id)) nodes.set(id, { id, type }); return id; };
  const e = (a, b, label, source) => edges.push({ from: a, to: b, label, source });
  const root = n(r.domain, "domain"), d = r.dns || {};
  if (ok(r.rdap) && r.rdap.registrar) e(root, n(r.rdap.registrar, "registrar"), "registrar", "RDAP");
  (d.NS || []).forEach((x) => e(root, n(x, "nameserver"), "NS", "DNS"));
  ((r.infra || {}).mailProviders || []).forEach((x) => e(root, n(x, "mail"), "mail", "MX records"));
  ((r.infra || {}).hosting || []).forEach((x) => e(root, n(x, "hosting"), "hosted on", "ASN holder name"));
  (Array.isArray(r.ipIntel) ? r.ipIntel : []).forEach((i) => { e(root, n(i.ip, "ip"), "A/AAAA", "DNS"); i.asns.forEach((a) => e(i.ip, n(a.asn, "asn"), "announced by", "RIPEstat")); });
  (r.subdomainStatus || []).slice(0, 25).forEach((s) => e(root, n(s.name, "subdomain"), "subdomain", "CT logs / OTX / Anubis"));
  if (ok(r.profile)) r.profile.social.forEach((p) => e(root, n(p.url, "social"), p.confidence, p.via || "public lookup"));
  if (Array.isArray(r.typosquats)) r.typosquats.slice(0, 8).forEach((t) => e(root, n(t.domain, "lookalike"), "lookalike", "DNS permutation"));
  if (ok(r.website)) (r.website.techStack || []).slice(0, 8).forEach((t) => e(root, n(t, "technology"), "uses", "HTTP response / HTML"));
  return { nodes: [...nodes.values()], edges };
}

const has = (o) => !!o && typeof o === "object" && Object.entries(o).some(([k, v]) => k !== "error" && v != null && v !== false && !(Array.isArray(v) && !v.length) && !(typeof v === "object" && !Array.isArray(v) && !Object.keys(v).length));
function evidence(r) {
  const at = r.generatedAt, row = (module, source, confidence, o) => ({ module, source, confidence, at, status: o && o.error ? `failed (${o.error})` : has(o) ? "ok" : "no data returned" });
  return [
    row("Domain & DNS", "RDAP (rdap.org), WHOIS, public DNS", "High", r.rdap), row("Subdomains", "crt.sh, AlienVault OTX, Anubis", "Medium", (r.subdomainsError ? { error: r.subdomainsError } : { subdomains: r.subdomains })),
    row("IP & ASN", "RIPEstat", "High", r.ipIntel), row("Ports & CVEs", "Shodan InternetDB (not verified)", "Medium", r.ipIntel),
    row("Exploited CVEs", "CISA KEV catalog", "High", has(r.ipIntel) ? { checked: true } : r.ipIntel), row("Company & social", "Target website (JSON-LD, links), GitHub API", "High if linked on site", r.profile),
    row("TLS & headers", "Direct HTTPS/TLS request to target", "High", r.ssl), row("Email security", "Public DNS TXT/CAA", "High", r.emailAuth),
    row("Archives", "Wayback CDX API", "High", r.wayback), row("Threat feeds", "OpenPhish community feed; URLhaus if key set", "Medium", r.threat && r.threat.openphish),
  ];
}
module.exports = { classify, media, timeline, graph, evidence };
