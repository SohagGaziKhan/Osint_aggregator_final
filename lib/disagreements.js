// Source disagreement tracking (prompt section 8): when two independent-looking sources give different values for the same fact,
// keep BOTH and label the pair CONTRADICTED. Nothing is silently resolved. Only compares when both sides returned a value.
const normName = (s) => String(s || "").toLowerCase().replace(/[^a-z0-9 ]/g, " ").replace(/\b(inc|llc|ltd|limited|corp|corporation|co|gmbh|sa)\b/g, " ").replace(/\s+/g, " ").trim();
const day = (s) => { const t = Date.parse(s); return Number.isFinite(t) ? Math.round(t / 864e5) : null; };
function find(r) {
  const out = [], w = r.whois || {}, d = r.rdap || {};
  if (w.error || d.error) return out;
  const a = normName(w.registrar), b = normName(d.registrar);
  if (a && b && a !== b && !a.includes(b) && !b.includes(a)) out.push({ field: "registrar", verification: "CONTRADICTED", values: [{ source: "RDAP", value: d.registrar }, { source: "WHOIS", value: w.registrar }] });
  const x = day(w.expiryDate), y = day(d.expires);
  if (x !== null && y !== null && Math.abs(x - y) > 1) out.push({ field: "expiry date", verification: "CONTRADICTED", values: [{ source: "RDAP", value: d.expires }, { source: "WHOIS", value: w.expiryDate }] });
  return out;
}
module.exports = { find };
