const SENSITIVE = { 21: "FTP", 23: "Telnet", 445: "SMB", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB" };
const ok = (x) => x && !x.error;

/**
 * Prioritised findings. Each carries source, timestamp, confidence, a verified flag and a fix.
 * A "high" finding that is not high-confidence (Shodan data, DNS heuristics) counts as medium for the overall level.
 */
function summarize(r, exploited) {
  const at = r.generatedAt || new Date().toISOString(), f = [];
  const add = (sev, msg, source, confidence, remediation, verified = true) => f.push({ sev, msg, source, confidence, verified, remediation, at });
  const TLS = "TLS handshake with the target", HTTP = "HTTP response from the target", DNS = "Public DNS";
  if (ok(r.ssl)) {
    if (r.ssl.daysLeft < 0) add("high", "SSL certificate has expired", TLS, "High", "Renew the certificate now and automate renewal (for example ACME / Let's Encrypt).");
    else if (r.ssl.daysLeft < 30) add("medium", `SSL certificate expires in ${r.ssl.daysLeft} days`, TLS, "High", "Renew before expiry; automate renewal and monitor the expiry date.");
    if (!r.ssl.trusted) add("high", "SSL certificate is not trusted by the default CA store", TLS, "High", "Install the full certificate chain from a public CA (check for a missing intermediate).");
  }
  if (ok(r.securityHeaders)) {
    if (+r.securityHeaders.score.split("/")[0] < 3) add("medium", `Only ${r.securityHeaders.score} common security headers are set`, HTTP, "High", "Add HSTS, Content-Security-Policy, X-Content-Type-Options, frame protection, Referrer-Policy and Permissions-Policy.");
    (r.securityHeaders.cookies || []).filter((c) => !c.secure || !c.httpOnly).forEach((c) => add("low", `Cookie "${c.name}" missing ${[!c.secure && "Secure", !c.httpOnly && "HttpOnly"].filter(Boolean).join("/")}`, "Set-Cookie header", "High", "Set Secure, HttpOnly and SameSite on session cookies."));
  }
  if (ok(r.emailAuth)) {
    if (!r.emailAuth.spf) add("medium", "No SPF record (email spoofing risk)", DNS, "High", "Publish an SPF record listing only your mail senders and ending in -all or ~all.");
    else if (/^[+?]all$/.test(r.emailAuth.spfPolicy)) add("high", `SPF policy "${r.emailAuth.spfPolicy}" allows anyone to send`, DNS, "High", "Replace it with a strict policy (-all or ~all) listing authorised senders.");
    if (!r.emailAuth.dmarc) add("medium", "No DMARC record", DNS, "High", "Publish DMARC: start with p=none and reporting, then move to quarantine and reject.");
    else if (r.emailAuth.dmarcPolicy === "none") add("low", "DMARC policy is p=none (monitoring only)", DNS, "High", "Review the reports, then enforce with p=quarantine or p=reject.");
  }
  if (ok(r.hardening) && !r.hardening.caa.length) add("low", "No CAA record", DNS, "High", "Publish CAA records limiting which certificate authorities may issue for the domain.");
  if (ok(r.securityTxt) && !r.securityTxt.found) add("low", "No security.txt published", HTTP, "High", "Publish /.well-known/security.txt with a Contact line (RFC 9116).");
  const SH = "Shodan InternetDB (IP-to-CVE and port data, may be stale)";
  if (exploited.length) add("high", `${exploited.length} CVE ID(s) that Shodan associates with your IPs are also in CISA's Known Exploited list (unverified match): ${exploited.slice(0, 5).join(", ")}`, `${SH} + CISA KEV`, "Medium", "Confirm which software and version really run on the host; patch or remove the affected service.", false);
  const ips = Array.isArray(r.ipIntel) ? r.ipIntel : [], cves = ips.reduce((n, i) => n + i.vulns.length, 0);
  if (cves) add("medium", `Possible CVE exposure: ${cves} CVE ID(s) associated with the IPs (not verified)`, SH, "Low", "Verify installed versions; ignore if the banner belongs to a CDN or patches were backported.", false);
  ips.forEach((i) => i.ports.filter((p) => SENSITIVE[p]).forEach((p) => add("high", `${SENSITIVE[p]} port ${p} appears open on ${i.ip}`, SH, "Medium", "If it is really reachable, restrict it with a firewall or VPN; confirm with your own scan.", false)));
  (r.subdomainStatus || []).filter((s) => s.takeover).forEach((s) => add("high", `${s.name}: ${s.takeover}`, "DNS (CNAME and A lookups)", "Medium", "Remove the dangling DNS record or reclaim the service; verify the target is really unclaimed.", false));
  if (Array.isArray(r.typosquats) && r.typosquats.length) add("low", `${r.typosquats.length} lookalike domain(s) currently resolve`, "DNS permutation lookups", "Low", "Review them; consider registering key variants and monitoring for abuse.", false);
  const op = r.threat && r.threat.openphish; if (ok(op) && op.hits.length) add("high", `${op.hits.length} phishing URL(s) on this domain in the OpenPhish feed`, "OpenPhish community feed", "High", "Remove the content, find how it was uploaded, rotate credentials and request delisting.");
  const uh = r.threat && r.threat.urlhaus; if (ok(uh) && uh.urls) add("high", `${uh.urls} malware URL(s) listed on URLhaus`, "URLhaus", "High", "Remove the malware, investigate the compromise and request delisting.");
  const rank = { high: 0, medium: 1, low: 2 }, eff = (x) => (x.sev === "high" && x.confidence !== "High" ? "medium" : x.sev);
  f.sort((a, b) => rank[a.sev] - rank[b.sev]);
  return {
    level: f.some((x) => eff(x) === "high") ? "High" : f.some((x) => eff(x) === "medium") ? "Medium" : "Low",
    note: "Findings based on Shodan or DNS heuristics are unverified leads; they never raise the overall level to High on their own. Verify before acting.",
    findings: f,
  };
}
module.exports = { summarize };
