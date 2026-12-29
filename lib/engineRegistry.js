// The 12 logical engine families, each mapped to the real collectors (evidence modules) that implement it.
// Status is DERIVED from what actually ran in a report; nothing here is a claim about live availability.
const FAMILIES = [
  ["DNS Intelligence", ["Domain & DNS"]], ["Certificate & Subdomain", ["Subdomains", "TLS & headers"]], ["FQDN & Email", ["Email security", "Subdomains"]],
  ["Search Intelligence", null, "link builder only; no search results are retrieved"], ["Social Intelligence", ["Company & social"]], ["Historical Intelligence", ["Archives"]],
  ["Threat Intelligence", ["Threat feeds", "Exploited CVEs", "Ports & CVEs"]], ["Evidence Normalization", "builtin"], ["Source Verification", "builtin"],
  ["Investigation Orchestration", "builtin"], ["Relationship Graph", "graph"], ["Report Generation", "builtin"],
];
// Verification label: derived from the existing `verified` flag and confidence (documented rule, not a new claim).
const verification = (f) => (!f.verified ? "UNVERIFIED" : f.confidence === "High" ? "VERIFIED" : "PARTIALLY VERIFIED");
function status(report) {
  const ev = report.evidence || [];
  return FAMILIES.map(([name, src, note], i) => {
    let s;
    if (src === "builtin") s = "built-in (runs with every scan)";
    else if (src === "graph") s = report.graph && report.graph.nodes && report.graph.nodes.length ? "ok" : "no data";
    else if (!src) s = "not run: " + note;
    else { const rows = ev.filter((e) => src.includes(e.module)); s = !rows.length ? "not run" : rows.every((e) => e.status === "ok") ? "ok" : rows.some((e) => e.status === "ok") ? "partial" : /^(failed|blocked)/.test(rows[0].status) && rows.every((e) => /^(failed|blocked)/.test(e.status)) ? "failed" : "no data"; }
    return { n: i + 1, name, status: s, collectors: Array.isArray(src) ? src : [] };
  });
}
module.exports = { FAMILIES, status, verification };
