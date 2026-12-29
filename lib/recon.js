const net = require("net");
const { safe } = require("./util");
const { whoisLookup, parseWhoisFields } = require("./whoisModule");
const { rdapLookup } = require("./rdapModule");
const { resolveDnsRecords } = require("./dnsModule");
const { findSubdomains, findSubdomainsDetailed, checkSubdomains } = require("./subdomainModule");
const { analyzeWebsite, fetchRobotsTxt, fetchSitemap } = require("./websiteModule");
const { generateDorks } = require("./dorkModule");
const { ipIntel } = require("./ipIntelModule");
const { waybackSnapshots, waybackUrls } = require("./waybackModule");
const { securityHeaders, sslInfo, emailAuth, dnsHardening, securityTxt } = require("./securityModule");
const { getKev } = require("./kevModule");
const { typosquats } = require("./typosquatModule");
const { collectProfile } = require("./profileModule");
const { threatIntel } = require("./threatModule");
const { githubFootprint } = require("./githubModule");
const { classify, media, timeline, graph, evidence } = require("./enrichModule");
const { summarize } = require("./riskModule");
const ok = (x) => x && !x.error;
const { diffAndSave } = require("./historyModule");
const { createCollector, runCollector } = require("./collectorAdapter");
const { technologyIntelligence, owaspIntelligence, dnsSecurityIntelligence, cveIntelligence } = require("./passiveIntelligence");
const { buildModuleResults, validateModuleResults } = require("./moduleResults");

const DOMAIN_RE = /^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
class ReconError extends Error { constructor(m, status = 400) { super(m); this.status = status; } }
async function runLimited(tasks, limit) {
  const out = new Array(tasks.length), width = Math.max(1, Math.min(tasks.length || 1, Number(limit) || 8));
  let next = 0;
  async function worker() {
    while (true) {
      const i = next++;
      if (i >= tasks.length) return;
      try { out[i] = await tasks[i](); } catch (e) { out[i] = { error: String(e && e.message || e) }; }
    }
  }
  await Promise.all(Array.from({ length: width }, worker));
  return out;
}

function normalizeDomain(input) {
  return String(input || "").trim().toLowerCase().replace(/^https?:\/\//, "").split(/[\/?#]/)[0].replace(/:\d+$/, "").replace(/\.$/, "");
}

/** True for loopback / private / link-local / reserved addresses (SSRF guard). */
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  const l = ip.toLowerCase();
  return l === "::1" || l === "::" || l.startsWith("fc") || l.startsWith("fd") || l.startsWith("fe80") || l.startsWith("::ffff:");
}

/** Syntax-level target check (no network). Used by runRecon and before a background job is queued, so a bad name never costs quota. */
function assertPublicName(raw) {
  const domain = normalizeDomain(raw);
  if (!domain) throw new ReconError("Please provide a domain.");
  if (net.isIP(domain) || !DOMAIN_RE.test(domain) || /\.(local|localhost|localdomain|internal|lan|corp|home|intranet|private|test|invalid|example|arpa)$/.test(domain))
    throw new ReconError("Please enter a valid public domain name (e.g. example.com).");
  return domain;
}
async function runRecon(raw, onProgress) {
  const domain = assertPublicName(raw);
  const baseUrl = `https://${domain}`;
  // Real execution events (prompt: investigation timeline). Every entry is something that actually happened, in order.
  const events = [{ at: new Date().toISOString(), type: "investigation_started", detail: domain }];
  const ev = (e) => events.push({ at: new Date().toISOString(), ...e });

  const dns0 = Date.now(); ev({ type: "collector_started", collector: "DNS" });
  const dnsRecords = await resolveDnsRecords(domain);
  ev({ type: "collector_finished", collector: "DNS", ms: Date.now() - dns0, attempts: 1 });
  if (onProgress) onProgress("DNS", true);
  const ips = [...(dnsRecords.A || []), ...(dnsRecords.AAAA || [])];
  if (ips.some(isPrivateIp)) throw new ReconError("Domain resolves to a private/internal address; refusing to scan.");

  // Collectors expose a uniform runtime contract; failures remain isolated in the report.
  const BK = require("./breaker");
  const T = (name, fn, tries = 2) => async () => {
    const adapter = createCollector({
      id: name,
      collect: fn,
      retries: Math.max(0, tries - 1),
      timeoutMs: Number(process.env.COLLECTOR_TIMEOUT_MS) || 60000,
    });
    const result = await runCollector(adapter, { domain }, {
      circuit: BK,
      onSkip: (r) => {
        ev({ type: "collector_skipped", collector: name, error: r.error });
        if (onProgress) onProgress(name, false);
      },
      onStart: () => ev({ type: "collector_started", collector: name }),
      onFinish: (r) => {
        ev({ type: r.ok ? "collector_finished" : "collector_failed", collector: name, ms: r.durationMs, attempts: r.attempts, error: r.error ? r.error.slice(0, 160) : null, diagnostics: r.diagnostics });
        if (onProgress) onProgress(name, r.ok);
      },
    });
    return result.ok ? result.value : { error: result.error };
  };

  const collectorTasks = [
    T("WHOIS", () => whoisLookup(domain)), T("RDAP", () => rdapLookup(domain)), T("Subdomains", async () => {
      const discovered = await findSubdomainsDetailed(domain);
      const checked = await checkSubdomains(discovered.names, { wildcard: discovered.wildcard });
      const byName = new Map(checked.map((s) => [s.name, s]));
      return {
        hosts: discovered.names.map((name) => ({
          ...(byName.get(name) || { name, live: false, ips: [], ipv6: [], cname: null, takeover: null, resolutionChecked: false, recordTypes: [] }),
          name,
          rootDomain: domain,
          sources: discovered.sources[name] || [],
          firstSeenAt: null,
          lastObservedAt: discovered.collectedAt,
          collectedAt: discovered.collectedAt,
          confidence: (discovered.sources[name] || []).length > 1 ? "High" : "Medium",
          verificationStatus: byName.get(name) && byName.get(name).wildcardOnly ? "Wildcard-only; not independently verified" : byName.get(name) && byName.get(name).recordTypes && byName.get(name).recordTypes.length ? "DNS records observed" : "Discovered; DNS unresolved",
        })),
        providers: discovered.providers,
        wildcard: discovered.wildcard,
        collectedAt: discovered.collectedAt,
        discoveredCount: discovered.names.length,
        checkedCount: checked.length,
      };
    }),
    T("Website", () => analyzeWebsite(baseUrl)), T("robots.txt", () => fetchRobotsTxt(baseUrl)), T("Sitemap", () => fetchSitemap(baseUrl)),
    T("Security headers", () => securityHeaders(baseUrl)), T("SSL", () => sslInfo(domain)), T("SPF/DMARC", () => emailAuth(domain)),
    T("Wayback", () => waybackSnapshots(domain)), T("IP & ASN", () => ipIntel(ips)), T("DNS hardening", () => dnsHardening(domain)), T("security.txt", () => securityTxt(baseUrl)),
    T("Lookalikes", () => typosquats(domain)), T("Archived URLs", () => waybackUrls(domain)), T("CISA KEV", () => getKev()),
    T("Company profile", () => collectProfile(baseUrl, domain)), T("Threat feeds", () => threatIntel(domain)),
  ];
  const [whoisRaw, rdap, subdomainCollection, website, robotsTxt, sitemap, sec, ssl, email, wayback, ipData, hardening, secTxt, typo, wbUrls, kev, profile, threat] = await runLimited(collectorTasks, process.env.COLLECTOR_CONCURRENCY || 8);
  const cveSourcesResult = await T("CVE sources", async () => require("./vulnerabilitySources").enrichVulnerabilitySources(ipData, technologyIntelligence(website)))();

  const subdomainStatus = subdomainCollection && !subdomainCollection.error && Array.isArray(subdomainCollection.hosts)
    ? subdomainCollection.hosts
    : [];
  const subs = subdomainStatus;
  const subdomainProviders = subdomainCollection && !subdomainCollection.error ? subdomainCollection.providers || {} : {};
  const ext = require("./externalTools").takeResults(domain);
  const ipList = Array.isArray(ipData) ? ipData : [];
  const allCves = ipList.flatMap((i) => i.vulns);
  const exploitedCves = kev instanceof Set ? [...new Set(allCves.filter((c) => kev.has(c)))] : [];

  const ghUrl = ok(profile) ? (profile.social.find((p) => p.platform === "github" && p.confidence !== "Unverified") || {}).url : null;
  const github = ghUrl ? await safe(githubFootprint(ghUrl.split("/").pop())) : null;

  const report = {
    domain, generatedAt: new Date().toISOString(), investigationId: "INV-" + require("crypto").randomBytes(5).toString("hex").toUpperCase(),
    whois: { ...(whoisRaw.raw ? parseWhoisFields(whoisRaw.raw) : {}), rawAvailable: !!whoisRaw.raw, error: whoisRaw.error || null },
    profile, threat, github, infra: classify(dnsRecords, ipData), media: media(profile), rdap, dns: dnsRecords, ipIntel: ipData, exploitedCves,
    subdomainProviders, subdomainFallback: subdomainCollection && !subdomainCollection.error ? subdomainCollection.fallback || null : null, subdomainDiscoveredCount: subdomainCollection && !subdomainCollection.error ? subdomainCollection.discoveredCount : null,
    subdomainCheckedCount: subdomainCollection && !subdomainCollection.error ? subdomainCollection.checkedCount : null,
    subdomainWildcard: subdomainCollection && !subdomainCollection.error ? subdomainCollection.wildcard || null : null,
    subdomains: subs.map((s) => s.name), subdomainStatus: subs, subdomainsError: (subdomainCollection && subdomainCollection.error) || null, externalTools: ext.tools, externalEmails: ext.emails,
    website, robotsTxt, sitemap, securityHeaders: sec, ssl, emailAuth: email, hardening, securityTxt: secTxt,
    technologies: technologyIntelligence(website), cveSources: cveSourcesResult && !cveSourcesResult.error ? cveSourcesResult : null, cveSourcesError: cveSourcesResult && cveSourcesResult.error || null, owasp: owaspIntelligence(sec, ssl),
    dnsSecurity: dnsSecurityIntelligence(dnsRecords, email, hardening, subs), cves: cveIntelligence(ipData, exploitedCves),
    wayback, waybackUrls: wbUrls, typosquats: typo, googleDorks: generateDorks(domain),
  };
  report.risk = summarize(report, exploitedCves);
  report.disagreements = require("./disagreements").find(report);
  { const ER = require("./engineRegistry"); const vAt = new Date().toISOString(), base = (report.risk.findings || []).map((f, i) => ({ ...f, id: "F-" + String(i + 1).padStart(3, "0"), verification: ER.verification(f) }));
    // Evidence record per finding. These fields are DERIVED from how the finding was collected, not independent proof: verifiedAt is when SoftInza applied the label.
    report.risk.findings = base.map((f) => ({ ...f, collectedAt: f.at || null, verifiedAt: vAt, method: f.verified ? "Direct check by SoftInza (DNS, TLS or HTTP request)" : "Third-party index or heuristic (not independently confirmed)",
      limitation: f.verified ? "Observed at collection time only; it may change afterwards." : "Third-party or heuristic data; it may be stale or wrong. Validate before acting.", related: base.filter((o) => o.id !== f.id && o.source === f.source).map((o) => o.id) })); }
  report.changes = diffAndSave(domain, {
    at: report.generatedAt, subdomains: report.subdomains,
    ports: ipList.flatMap((i) => i.ports.map((p) => `${i.ip}:${p}`)), vulns: allCves,
  });
  report.timeline = timeline(report); report.graph = graph(report); const noIp = !(report.dns && report.dns.A && report.dns.A.length) && !(report.dns && report.dns.AAAA && report.dns.AAAA.length);
  report.evidence = evidence(report).map((e, i) => {
    if (noIp && ["IP & ASN", "Ports & CVEs", "Exploited CVEs"].includes(e.module) && e.status === "no data returned") e = { ...e, status: "not run: no IP address was resolved" };
    return {
      ...e,
      evidenceId: `E-${String(i + 1).padStart(3, "0")}`,
      investigationId: report.investigationId,
      entity: report.domain,
      collectedAt: e.at,
      detectionMethod: "Passive public-source collector",
      verificationStatus: require("./classification").classify(e),
      classification: require("./classification").classify(e),
    };
  });
  report.modules = buildModuleResults(report);
  const contractErrors = validateModuleResults(report.modules);
  if (contractErrors.length) report.moduleContractErrors = contractErrors;
  { const counts = {}; (report.evidence || []).forEach((e) => { counts[e.classification] = (counts[e.classification] || 0) + 1; });
    ev({ type: "verification_applied", detail: Object.entries(counts).map(([k, v]) => `${k}: ${v}`).join(", ") });
    ev({ type: "investigation_finished", detail: `${(report.risk && report.risk.findings || []).length} findings` });
    report.execution = { startedAt: events[0].at, finishedAt: events[events.length - 1].at, durationMs: Date.now() - Date.parse(events[0].at), events, diagnostics: events.filter((e) => e.diagnostics).map((e) => ({ collector: e.collector, ...e.diagnostics })) }; }
  report.sourceDiagnostics = report.execution.diagnostics;
  return report;
}
require("./safeHttp").install();
module.exports = { runRecon, runLimited, assertPublicName, normalizeDomain, isPrivateIp, ReconError };
