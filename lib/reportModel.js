const ok = (x) => x && !x.error;
const j = (a) => (Array.isArray(a) ? a : []).map(String).join(", ");

/** Turns a recon report into an ordered, format-neutral model used by both the Word and PDF writers. */
function buildModel(r) {
  const S = [];
  const sec = (title, source, rows, bullets = []) => S.push({ title, source, rows: rows.filter(([, v]) => v != null && String(v) !== ""), bullets: bullets.filter(Boolean).map(String) });
  const d = r.dns || {}, rd = ok(r.rdap) ? r.rdap : {}, ips = Array.isArray(r.ipIntel) ? r.ipIntel : [], subs = Array.isArray(r.subdomainStatus) ? r.subdomainStatus : [];
  const pf = ok(r.profile) ? r.profile : null, ssl = ok(r.ssl) ? r.ssl : null, sh = ok(r.securityHeaders) ? r.securityHeaders : null, ea = ok(r.emailAuth) ? r.emailAuth : null;
  const wb = ok(r.wayback) ? r.wayback : null, hd = ok(r.hardening) ? r.hardening : null, gh = ok(r.github) ? r.github : null, th = r.threat || {}, md = r.media || {}, inf = r.infra || {}, site = ok(r.website) ? r.website : {};
  const c = pf ? pf.company : {}, m = pf ? pf.metadata : {};

  const ev = r.evidence || [], notOk = ev.filter((e) => e.status !== "ok"), status = notOk.length ? `PARTIAL: ${notOk.length} of ${ev.length} modules failed or returned no data (see Coverage & Limitations)` : "Complete for the modules that were run";
  const fnd = (r.risk && r.risk.findings) || [];
  sec("Executive Summary", "Computed from all modules below", [["Domain", r.domain], ["Investigation ID", r.investigationId || "n/a (scan predates this field)"], ["Report status", status], ["Overall risk", r.risk && r.risk.level], ["How to read", r.risk && r.risk.note], ["Generated", r.generatedAt]], fnd.map((f) => `[${f.sev.toUpperCase()}] ${f.id ? f.id + " " : ""}${f.msg} | ${f.verification || (f.verified ? "VERIFIED" : "UNVERIFIED")} | source: ${f.source} | confidence: ${f.confidence}${f.verified ? "" : " (unverified)"} | freshness: ${f.freshness || "not tracked"} | last seen: ${f.lastSeenAt || f.at}`));
  sec("Findings & Recommendations", "Remediation guidance per finding", [], fnd.map((f) => `${f.msg} => ${f.remediation}`));
  sec("Investigation Methodology", "How this report was produced", [["Collectors run", ev.length], ["Limits", "Each collector has a 60 s timeout and one retry; a failed collector never hides other results"], ["Connection type", "Passive public sources plus direct requests to the target (website, TLS certificate, security headers, robots.txt, sitemap), comparable to a normal browser visit"], ["Authorisation", "The requester confirmed they own or are authorised to assess the domain"], ["Report source", "Generated from persisted scan data, not re-collected"]],
    [...(r.modules || require("./engineRegistry").status(r)).map((x, i) => `Engine ${x.n || i + 1}. ${x.name}: ${x.status}${x.source ? `; sources: ${x.source.map((s) => s.name).join(", ")}` : ""}`), ...ev.map((e) => `${e.module}: [${e.classification || "n/a"}] source ${e.source}; status ${e.status}; confidence ${e.confidence}`)]);
  const w = r.whois || {};
  const dnsRows = Object.entries(d).filter(([, values]) => values != null && (!Array.isArray(values) || values.length)).map(([type, values]) => {
    const formatted = Array.isArray(values) ? values.map((value) => typeof value === "object" && value !== null
      ? Object.entries(value).map(([key, item]) => `${key}: ${[].concat(item).join(", ")}`).join("; ")
      : String(value)).join(" | ") : String(values);
    return [type, formatted];
  });
  sec("1. Domain & DNS Intelligence", "RDAP, WHOIS, public DNS", [
    ["Domain name", rd.domainName || r.domain],
    ["Registry domain ID", rd.registryDomainId || w.registryDomainId],
    ["Registrar", rd.registrar || w.registrar], ["Created", w.creationDate || rd.created], ["Expires", w.expiryDate || rd.expires],
    ["Last changed", w.updatedDate || rd.updated], ["Registrar IANA ID", rd.registrarIanaId || w.registrarIanaId],
    ["Registrar WHOIS server", rd.registrarWhoisServer || w.registrarWhoisServer], ["Registrar URL", w.registrarUrl],
    ["Name servers", j([...new Set([...(rd.nameServers || []), ...(w.nameServers || [])])])],
    ["Status", j([...new Set([...(rd.status || []), ...(w.status || [])])])],
    ["DNSSEC", rd.dnssec == null ? "" : rd.dnssec ? "Signed" : "Not signed"],
    ["WHOIS response", w.error ? `Unavailable: ${w.error}` : w.rawAvailable ? "Raw response received" : "No raw response"],
    ...dnsRows,
  ]);
  const providerRows = Object.entries(r.subdomainProviders || {}).map(([source, result]) => [`Source: ${source}`, typeof result === "string" ? result : result && result.status || String(result)]);
  sec("2. Subdomain & Certificate Discovery", "crt.sh, AlienVault OTX, Anubis, public DNS, TLS handshake", [
    ["Collection status", r.subdomainsError ? `Unavailable: ${r.subdomainsError}` : "Completed for available public sources"],
    ["Subdomains found", r.subdomainDiscoveredCount ?? subs.length], ["Host DNS lookups completed", r.subdomainCheckedCount ?? subs.filter((s) => s.resolutionChecked !== false).length],
    ["IPv4 A answers", subs.filter((s) => s.live).length], ["IPv6 AAAA answers", subs.filter((s) => (s.ipv6 || []).length).length],
    ["Certificate subject", ssl && ssl.subject], ["Issuer", ssl && ssl.issuer], ["Valid until", ssl && `${ssl.validTo} (${ssl.daysLeft} days left)`],
    ["Protocol", ssl && ssl.protocol], ["Trusted", ssl && (ssl.trusted ? "Yes" : "No")], ...providerRows,
  ], subs.map((s) => `${s.name} [${s.resolutionChecked === false ? "DNS not checked (lookup limit)" : [s.live && "IPv4 A", (s.ipv6 || []).length && "IPv6 AAAA", s.cname && "CNAME"].filter(Boolean).join(", ") || "no A/AAAA/CNAME answer observed"}]${s.ips && s.ips.length ? " IPv4: " + j(s.ips) : ""}${s.ipv6 && s.ipv6.length ? " IPv6: " + j(s.ipv6) : ""}${s.cname ? " CNAME: " + s.cname : ""}${s.sources && s.sources.length ? " | sources: " + j(s.sources) : ""}${s.confidence ? " | confidence: " + s.confidence : ""}${s.verificationStatus ? " | verification: " + s.verificationStatus : ""}${s.takeover ? " - UNVERIFIED WARNING: " + s.takeover : ""}`));
  sec("3. IP, ASN & Infrastructure Intelligence", "RIPEstat, Shodan InternetDB (unverified), CISA KEV, MX/ASN classification", [["Hosting / CDN", j(inf.hosting)], ["Mail provider", j(inf.mailProviders)], ["Known exploited CVEs (KEV)", j(r.exploitedCves)]],
    ips.map((i) => `${i.ip} | ${i.prefix || "-"} | ${i.asns.map((a) => a.asn + " " + a.holder).join("; ")} | ports: ${j(i.ports) || "-"} | CVEs: ${j(i.vulns.slice(0, 10)) || "-"}`));
  sec("4. Company & Brand Intelligence", "Target website (JSON-LD, Open Graph)", [
    ["Name", c.name], ["Description", c.description], ["Tagline", c.tagline], ["Logo", c.logo], ["Founded", c.foundingDate], ["Address", c.address],
    ["Published emails", j(c.emails)], ["Published phones", j(c.phones)], ["Crawled public pages", pf && j(pf.crawledPages)], ["Contact evidence", pf && j((pf.contacts && pf.contacts.emails || []).map(x => `${x.value} @ ${x.sourceUrl}`))], ["Schema.org types", j(m.schemaTypes)],
    ["Company pages", pf && Object.entries(pf.pages || {}).map(([type, urls]) => `${type}: ${j(urls)}`).join(" | ")],
    ["Website language", m.lang], ["Technology", j(site.techStack)], ["Source", pf && pf.source], ["Collected at", pf && pf.fetchedAt],
  ]);
  sec("5. Social Media & Handle Discovery", "Website links, structured data, GitHub API; verified by direct request", [["Classes", "Officially linked / Strong match / Unverified"]], pf ? pf.social.map((p) => `${p.platform}: ${p.url} - ${p.confidence}${p.reachable === null ? " (login wall)" : p.reachable === false ? " (unreachable)" : ""}`) : []);
  sec("6. Public Email References & Domain Context", "Target website, public DNS", [["Published emails", j(c.emails)], ["Published phones", j(c.phones)], ["SPF", ea && (ea.spf ? `${ea.spf} (${ea.spfPolicy})` : "none")], ["DMARC", ea && (ea.dmarc ? `${ea.dmarc}` : "none")], ["DKIM selectors", hd && j(hd.dkim)], ["MTA-STS", hd && (hd.mtaSts ? "yes" : "no")], ["CAA", hd && j(hd.caa)], ["Mail provider", j(inf.mailProviders)]]);
  S[S.length - 1].bullets.push(...(r.externalEmails || []).map((e) => `External tool result (unverified): ${e.email} [${e.sources.join(", ")}]`));
  sec("7. Public Documents & Search Results", "Target website, Wayback CDX; Google Dorks are links only", [["Archived URLs", ok(r.waybackUrls) ? r.waybackUrls.total : ""]], [...(m.pdfs || []).map((u) => "PDF: " + u), ...(ok(r.waybackUrls) ? r.waybackUrls.interesting.map((u) => "Archived (sensitive-looking): " + u) : []), ...(pf ? Object.entries(pf.pages).map(([t, u]) => `${t}: ${u.join(", ")}`) : []), ...(r.googleDorks || []).filter((x) => x.cat !== "Reviews & ratings").map((x) => `Dork [${x.cat}] ${x.query}`)]);
  sec("8. Website Metadata, Sitemap & Archives", "Target website, Wayback CDX", [["HTTP status", site.httpStatus], ["Final URL", site.finalUrl], ["Title", site.title], ["Canonical", site.canonical || m.canonical], ["Language", site.language || m.lang], ["Headings observed", j(site.headings)], ["Schema.org types", j(site.jsonLdTypes || m.schemaTypes)], ["Feeds", j(m.feeds)], ["robots.txt", r.robotsTxt && (r.robotsTxt.found ? `${r.robotsTxt.lines.length} lines` : "not found")], ["sitemap.xml", r.sitemap && (r.sitemap.found ? `${r.sitemap.urls.length} URLs listed` : "not found")], ["Security headers", sh && sh.score], ["Wayback snapshots (monthly)", wb && wb.total], ["First snapshot", wb && wb.first && wb.first.date], ["Latest snapshot", wb && wb.last && wb.last.date]]);
  const tech = Array.isArray(r.technologies) ? r.technologies : [];
  sec("Technology Intelligence", "Public website fingerprint", [], tech.map((t) => `${t.name} | evidence: ${t.evidence} | confidence: ${t.confidence}`));
  const ow = Array.isArray(r.owasp) ? r.owasp : [];
  sec("OWASP Top 10 Intelligence", "OWASP Top 10:2025; passive observations only", [], ow.map((x) => `${x.id} ${x.name} | assessment: ${x.assessment} | confidence: ${x.confidence} | limitation: ${x.limitation}`));
  const dnsSec = Array.isArray(r.dnsSecurity) ? r.dnsSecurity : [];
  sec("DNS Security Intelligence", "Public DNS and mail-policy records; no active testing", [], dnsSec.map((x) => `${x.threat} | ${x.assessment} | confidence: ${x.confidence} | ${x.description}`));
  const cves = Array.isArray(r.cves) ? r.cves : [];
  const publicCves = [...(r.cveSources && r.cveSources.nvd || []), ...(r.cveSources && r.cveSources.osv || [])];
  sec("CVE Intelligence", "NVD, OSV and public IP intelligence indexes; exact version verification required", [], [...cves.map((x) => `${x.ip} ${x.cve} | ${x.status} | confidence: ${x.confidence} | ${x.limitation}`), ...publicCves.map((x) => `${x.source} ${x.package || x.cpe || ""} ${x.cve || ""} | ${x.severity || x.summary || x.error || "no match"} | confidence: ${x.confidence || "unknown"}`)]);
  sec("9. Threat Intelligence & Reputation", "OpenPhish, URLhaus (optional key), CISA KEV, Shodan InternetDB, DNS permutations", [["OpenPhish", ok(th.openphish) ? (th.openphish.hits.length ? th.openphish.hits.join(", ") : `no match (${th.openphish.feedSize} URLs checked)`) : "unavailable"], ["URLhaus", th.urlhaus && (th.urlhaus.skipped || (ok(th.urlhaus) ? `${th.urlhaus.status}, ${th.urlhaus.urls} URLs` : "unavailable"))], ["Takeover candidates", subs.filter((s) => s.takeover).length]],
    (Array.isArray(r.typosquats) ? r.typosquats : []).map((t) => `Lookalike resolving: ${t.domain} (${t.ips[0]})`));
  sec("10. Image & Media Intelligence", "Target website; reverse-search links only", [["Images on homepage", md.imageCount], ["Without alt text", md.imagesWithoutAlt]], [...(md.assets || []).map((a) => `${a.type}: ${a.url}`), ...(md.reverse || []).map((x) => `${x.asset} via ${x.engine}: ${x.url}`)]);
  sec("11. Public Professional Footprint", "GitHub API, target website", [["GitHub", gh && gh.url], ["Type", gh && gh.type], ["Public repos", gh && gh.publicRepos], ["Followers", gh && gh.followers], ["Languages", gh && j(gh.languages)], ["Careers page", pf && pf.pages.careers && pf.pages.careers.join(", ")]], gh ? gh.topRepos.map((x) => `${x.name} (${x.stars} stars, ${x.lang || "n/a"})`) : []);
  sec("12. Historical Changes & Timeline", "RDAP, TLS, Wayback CDX, local scan history", [["Wayback comparison", wb && wb.comparison && wb.comparison.assessment], ["Comparison limitation", wb && wb.comparison && wb.comparison.limitation]], [...(r.timeline || []).map((e) => `${e.date} - ${e.event} (${e.source})`), ...(r.changes && !r.changes.first ? [`Since ${r.changes.since}: +${r.changes.subdomains.added.length}/-${r.changes.subdomains.removed.length} subdomains, +${r.changes.ports.added.length}/-${r.changes.ports.removed.length} ports, +${r.changes.vulns.added.length}/-${r.changes.vulns.removed.length} CVEs`] : ["First scan of this domain: no comparison available yet."]) ]);
  const g = r.graph || { nodes: [], edges: [] };
  sec("13. Entity Relationship Graph", "Derived from the findings above", [["Entities", g.nodes.length], ["Relationships", g.edges.length]], g.edges.slice(0, 80).map((e) => `${e.from}  --${e.label}-->  ${e.to}  [source: ${e.source}]`));
  sec("14. Evidence & Sources", "Every module with its source, status and confidence", [], (r.evidence || []).map((e) => `${e.module}: ${e.source} | status: ${e.status} | confidence: ${e.confidence} | ${e.at}`));
  sec("15. Coverage & Limitations", "Evidence table, collector results", [["Evidence rows", ev.length], ["Evidence rows with data", ev.length - notOk.length], ["Standardized modules", (r.modules || []).length], ["Unavailable / failed modules", (r.modules || []).filter((m) => ["Unavailable", "Failed"].includes(m.status)).length]], [...(r.disagreements || []).map((d) => `CONTRADICTED - sources disagree on ${d.field}: ${d.values.map((v) => `${v.source}=${v.value}`).join("; ")} (both kept; neither is assumed correct)`), ...(r.externalTools || []).map((t) => `${t.id === "softinza" ? "Internal engine" : "External tool"} ${t.label}: ${t.status} (${t.hosts} hosts, ${t.emails} emails reported; passive use only)${t.detail && t.detail.length ? " - " + t.detail.join("; ") : ""}${t.reason ? " [ran because: " + t.reason + "]" : ""}`), ...(r.modules || []).filter((m) => m.status !== "Completed").map((m) => `${m.name}: ${m.status}${m.errors.length ? ` (${m.errors.join("; ")})` : ""}`), ...notOk.map((e) => `${e.module}: ${e.status} (source: ${e.source})`), "A module marked failed or no data means the information is unknown, not that it does not exist.", "Findings from third-party indexes (e.g. Shodan InternetDB) are unverified. Google Dorks are links only; no search results were retrieved.", "Public sources can be incomplete or outdated; this report does not claim full coverage of the public internet."]);
  const fl = (r.risk && r.risk.findings) || [];
  const unseen = r.unobservedFindings || [];
  sec("Finding Evidence Appendix", "Per-finding evidence record. Freshness describes this user's saved scan history; unavailable or unobserved items are not proof of remediation.", [["Findings", fl.length], ["Labelled at", (fl[0] && fl[0].verifiedAt) || "n/a"], ["Prior findings not observed", unseen.length]],
    [...fl.map((f) => `${f.id || "-"} [${f.verification || "n/a"}] ${f.msg} | method: ${f.method || "n/a"} | source: ${f.source} | collected: ${f.collectedAt || f.at || "n/a"} | first seen: ${f.firstSeenAt || "n/a"} | last seen: ${f.lastSeenAt || f.at || "n/a"} | freshness: ${f.freshness || "not tracked"} | availability: ${f.availability || "n/a"} | confidence: ${f.confidence} | limitation: ${f.limitation || "n/a"}${f.related && f.related.length ? " | related: " + f.related.join(", ") : ""}`),
      ...unseen.map((f) => `${f.id || "-"} [${f.freshness}] ${f.msg} | source: ${f.source} | first seen: ${f.firstSeenAt || "n/a"} | last seen: ${f.lastSeenAt || "n/a"} | availability: ${f.availability} | ${f.note}`),
      ...(!fl.length && !unseen.length ? ["No findings were recorded."] : [])]);
  const exe = r.execution || {}, evs = exe.events || [];
  sec("Investigation Timeline", "Recorded during the scan: real events, in order", [["Started", exe.startedAt || "not recorded"], ["Finished", exe.finishedAt || "not recorded"], ["Duration", exe.durationMs != null ? `${(exe.durationMs / 1000).toFixed(1)} s` : "not recorded"], ["Collectors failed", evs.filter((e) => e.type === "collector_failed").length]],
    evs.length ? evs.map((e) => `${e.at} ${e.type.replace(/_/g, " ")}${e.collector ? ": " + e.collector : ""}${e.ms != null ? ` (${e.ms} ms)` : ""}${e.attempts > 1 ? `, ${e.attempts} attempts` : ""}${e.error ? " - " + e.error : ""}${e.detail ? " - " + e.detail : ""}`) : ["No execution events were recorded for this report (it predates this feature)."]);
  const gd = r.googleDorks || [];
  sec("Google Dorking", "Generated query list (links only)", [["Queries generated", gd.length], ["Categories", [...new Set(gd.map((d) => d.cat))].join(", ") || "none"], ["Execution", "Not executed. SoftInza did not run these searches and retrieved no results; open each link yourself, and review only content you are authorised to assess."]],
    gd.map((d) => `[${d.cat}] ${d.label}: ${d.query}`));
  const cnt = (s) => fnd.filter((f) => f.sev === s).length;
  sec("Investigation Summary", "What was found, what is unknown, what could not be verified", [["High / Medium / Low findings", `${cnt("high")} / ${cnt("medium")} / ${cnt("low")}`], ["Unverified findings", fnd.filter((f) => !f.verified).length], ["Prior findings unavailable or not observed", unseen.length], ["Source disagreements", (r.disagreements || []).length], ["Modules with data", `${ev.length - notOk.length} of ${ev.length}`]],
    [...notOk.map((e) => `Not determined: ${e.module} (${e.status})`), ...unseen.map((f) => `${f.freshness}: ${f.msg}; last seen ${f.lastSeenAt || "unknown"}. ${f.note}`), "Unverified findings must be validated before any action is taken.", "Absence of a finding in this report does not prove absence in reality."]);
  { const RK = [["Executive Summary", 0], ["Investigation Methodology", 1], ["Investigation Timeline", 1.5], ["Domain & DNS", 2], ["IP, ASN", 3], ["Subdomain", 4], ["Public Email", 5], ["Company", 6], ["Social", 7], ["Historical", 8], ["Public Documents", 9], ["Google Dorking", 10], ["Website Metadata", 11], ["Technology Intelligence", 11.5], ["Image", 12], ["Public Professional", 13], ["OWASP Top 10", 13.5], ["DNS Security", 13.6], ["CVE Intelligence", 13.7], ["Threat", 14], ["Entity Relationship", 15], ["Findings & Recommendations", 16], ["Evidence", 17], ["Finding Evidence Appendix", 17.5], ["Coverage", 18], ["Investigation Summary", 19]];
    const rk = (t) => { const e = RK.find(([k]) => t.replace(/^\d+\.\s*/, "").startsWith(k)); return e ? e[1] : 50; };
    S.sort((a, b) => rk(a.title) - rk(b.title)); S.forEach((s, i) => { const t = s.title.replace(/^\d+\.\s*/, ""); s.title = i === 0 ? t : `${i}. ${t}`; }); }
  return { investigationId: r.investigationId, title: `${require("./brand").name()} Intelligence Report`, graph: g, partial: notOk.length > 0, domain: r.domain, generatedAt: r.generatedAt, risk: r.risk && r.risk.level, sections: S };
}
module.exports = { buildModel };
