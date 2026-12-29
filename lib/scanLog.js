// Per-user scan history for the Dashboard. Counting rules (so nothing is double-counted):
//  total      = every scan attempt recorded (a cache hit counts once as its own attempt)
//  completed  = status "completed"; failed = status "failed"
//  findings   = sum of findings over completed, NON-cached scans only (a cache hit repeats old findings)
const db = require("./db");
const transaction = require("./dbTransaction");
const record = (userId, { domain, kind = "domain", status, risk = null, findings = 0, cached = false, sev = {}, partial = false, verified = 0 }) => {
  try { db.prepare("INSERT INTO scans (user_id, domain, kind, status, risk, findings, cached, created_at, high, medium, low, partial, verified) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)").run(userId, domain || null, kind, status, risk, findings | 0, cached ? 1 : 0, Date.now(), sev.high | 0, sev.medium | 0, sev.low | 0, partial ? 1 : 0, verified | 0); }
  catch (e) { console.error("scan log failed:", e.message); }
};
function dashboard(userId, days = 14, now = Date.now()) {
  const one = (sql, ...a) => Object.assign({}, db.prepare(sql).get(...a));
  const t = one("SELECT COUNT(*) total, SUM(status='completed') completed, SUM(status='failed') failed, SUM(status='cancelled') cancelled, COALESCE(SUM(CASE WHEN status='completed' AND cached=0 THEN findings END),0) findings, MIN(created_at) since, COALESCE(SUM(CASE WHEN status='completed' AND cached=0 THEN high END),0) high, COALESCE(SUM(CASE WHEN status='completed' AND cached=0 THEN medium END),0) medium, COALESCE(SUM(CASE WHEN status='completed' AND cached=0 THEN low END),0) low, COALESCE(SUM(CASE WHEN status='completed' AND partial=1 THEN 1 END),0) partial, COALESCE(SUM(CASE WHEN status='completed' AND cached=0 THEN verified END),0) verified FROM scans WHERE user_id=?", userId);
  const since = now - days * 864e5;
  const rows = db.prepare("SELECT strftime('%Y-%m-%d', created_at/1000, 'unixepoch') d, COUNT(*) n, SUM(status='failed') f FROM scans WHERE user_id=? AND created_at>=? GROUP BY d").all(userId, since).map((r) => ({ ...r }));
  const byDay = Object.fromEntries(rows.map((r) => [r.d, r]));
  const series = Array.from({ length: days }, (_, i) => { const d = new Date(now - (days - 1 - i) * 864e5).toISOString().slice(0, 10); return { date: d, scans: (byDay[d] || {}).n || 0, failed: (byDay[d] || {}).f || 0 }; });
  const risk = db.prepare("SELECT COALESCE(risk,'Unknown') risk, COUNT(*) n FROM scans WHERE user_id=? AND status='completed' AND cached=0 AND kind='domain' GROUP BY risk").all(userId).map((r) => ({ ...r }));
  const recent = db.prepare("SELECT domain, kind, status, risk, findings, cached, created_at createdAt FROM scans WHERE user_id=? ORDER BY created_at DESC, id DESC LIMIT 8").all(userId).map((r) => ({ ...r }));
  const reports = Object.assign({}, db.prepare("SELECT COUNT(*) n, MAX(id) latest FROM reports WHERE user_id=?").get(userId));
  const modules = db.prepare("SELECT collector, COUNT(*) runs, SUM(ok) ok FROM collector_runs WHERE user_id=? GROUP BY collector ORDER BY runs DESC, collector").all(userId).map((r) => ({ ...r }));
  const failedRecent = db.prepare("SELECT collector, domain, error, created_at createdAt FROM collector_runs WHERE user_id=? AND ok=0 ORDER BY id DESC LIMIT 8").all(userId).map((r) => ({ ...r }));
  return { modules, failedRecent, total: t.total || 0, completed: t.completed || 0, failed: t.failed || 0, cancelled: t.cancelled || 0, findings: t.findings || 0, partial: t.partial || 0, verified: t.verified || 0, severity: { high: t.high || 0, medium: t.medium || 0, low: t.low || 0 }, trackedSince: t.since || null, reports: reports.n || 0, latestReportId: reports.latest || null, series, risk, recent, timezone: "UTC" };
}
function recordRuns(userId, report) {
  try { transaction(() => { const ins = db.prepare("INSERT INTO collector_runs (user_id, investigation_id, domain, collector, ok, error, ms, created_at) VALUES (?,?,?,?,?,?,?,?)");
    for (const e of ((report.execution || {}).events || [])) if (/^collector_(finished|failed)$/.test(e.type)) ins.run(userId, report.investigationId || null, report.domain, e.collector, e.type === "collector_finished" ? 1 : 0, e.error || null, e.ms | 0, Date.parse(e.at) || Date.now()); }); }
  catch (e) { console.error("collector log failed:", e.message); }
}
// Audit trail: what happened, never the content of a report. detail is short free text; ip_hash is the salted-hash key already used for rate limits.
function audit(userId, action, detail, ipHash) {
  try { db.prepare("INSERT INTO audit_log (user_id, action, detail, ip_hash, created_at) VALUES (?,?,?,?,?)").run(userId || null, String(action).slice(0, 40), detail == null ? null : String(detail).slice(0, 200), ipHash || null, Date.now()); }
  catch (e) { console.error("audit failed:", e.message); }
}
const auditList = (userId, limit = 50) => db.prepare("SELECT action, detail, created_at createdAt FROM audit_log WHERE user_id=? ORDER BY id DESC LIMIT ?").all(userId, Math.min(200, Math.max(1, limit | 0))).map((r) => ({ ...r }));
try { db.prepare("DELETE FROM audit_log WHERE created_at < ?").run(Date.now() - (Math.max(1, +process.env.AUDIT_RETENTION_DAYS || 90)) * 864e5); } catch { /* retention is best effort */ }
// Aggregated over every signed-in user's scans on this server. Only collector names, times and an error CLASS are returned (raw errors can contain other users' targets).
function sourceHealth() {
  const cls = (e) => !e ? "Error" : /rate.?limit|429|too many/i.test(e) ? "Rate Limited" : /blocked|403|captcha|refused/i.test(e) ? "Blocked" : /timed? ?out|ETIMEDOUT|timeout/i.test(e) ? "Timeout" : /ENOTFOUND|ECONN|EAI_AGAIN|unavailable|unreachable/i.test(e) ? "Unavailable" : "Error";
  const rows = db.prepare("SELECT collector, COUNT(*) runs, SUM(ok) ok, MAX(CASE WHEN ok=1 THEN created_at END) lastOk, MAX(CASE WHEN ok=0 THEN created_at END) lastFail, CAST(AVG(ms) AS INTEGER) avgMs FROM collector_runs GROUP BY collector ORDER BY collector").all().map((r) => ({ ...r }));
  return rows.map((r) => { const last = db.prepare("SELECT ok, error FROM collector_runs WHERE collector=? ORDER BY id DESC LIMIT 10").all(r.collector).map((x) => ({ ...x })); let streak = 0; for (const x of last) { if (x.ok) break; streak++; }
    return { collector: r.collector, state: last[0] && last[0].ok ? "Available" : cls(last[0] && last[0].error), runs: r.runs, ok: r.ok, avgMs: r.avgMs, lastSuccess: r.lastOk, lastFailure: r.lastFail, failureStreak: streak }; });
}
// One investigation row + one row per finding, written for fresh scans of signed-in users. Lets the dashboard and /api/findings work without opening every saved report.
function recordInvestigation(userId, report) {
  try { transaction(() => { const now = Date.parse(report.generatedAt) || Date.now(), fl = (report.risk && report.risk.findings) || [], ex = report.execution || {}, partial = (report.evidence || []).some((e) => e.status !== "ok");
    db.prepare("INSERT OR IGNORE INTO investigations (investigation_id, user_id, domain, status, started_at, finished_at, duration_ms, findings, created_at) VALUES (?,?,?,?,?,?,?,?,?)").run(report.investigationId || "INV-" + now, userId, report.domain, partial ? "partial" : "completed", Date.parse(ex.startedAt) || null, Date.parse(ex.finishedAt) || null, ex.durationMs | 0, fl.length, now);
    const ins = db.prepare("INSERT INTO findings_log (user_id, investigation_id, domain, finding_id, sev, verification, msg, source, confidence, method, limitation, collected_at, verified_at, first_seen_at, last_seen_at, freshness, availability, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
    for (const f of fl) ins.run(userId, report.investigationId || null, report.domain, f.id || null, f.sev || null, f.verification || null, String(f.msg || "").slice(0, 400), String(f.source || "").slice(0, 200), f.confidence || null, f.method || null, f.limitation || null, f.collectedAt || null, f.verifiedAt || null, f.firstSeenAt || f.collectedAt || null, f.lastSeenAt || report.generatedAt || null, f.freshness || null, f.availability || null, now); }); }
  catch (e) { console.error("investigation log failed:", e.message); }
}
// Evidence is persisted separately from the compressed report so each module can be traced
// without exposing another user's raw target or collector errors.
function recordEvidence(userId, report) {
  try {
    transaction(() => {
      const ins = db.prepare("INSERT INTO evidence_log (user_id, evidence_id, investigation_id, entity, source_name, source_url, collected_at, detection_method, raw_reference, normalized_value, confidence, verification_status, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)");
      const modules = new Map((report.modules || []).map((m) => [m.module, m]));
      for (const e of (report.evidence || [])) {
        const match = [...modules.values()].find((m) => (m.evidenceIds || []).includes(e.evidenceId));
        const src = match && match.source && match.source[0];
        ins.run(userId, e.evidenceId || `E-${Date.now()}`, report.investigationId || null, e.entity || report.domain, e.source || (src && src.name) || null, (src && src.url) || null, e.collectedAt || e.at || report.generatedAt || null, e.detectionMethod || "Passive public-source collector", `report:${report.investigationId || "unknown"}#${e.evidenceId || "unknown"}`, JSON.stringify({ module: e.module, status: e.status }), e.confidence || null, e.verificationStatus || e.classification || null, Date.parse(report.generatedAt) || Date.now());
      }
    });
  } catch (e) { console.error("evidence log failed:", e.message); }
}
function evidenceList(userId, investigationId, { limit = 50, offset = 0 } = {}) {
  const total = Number(db.prepare("SELECT COUNT(*) n FROM evidence_log WHERE user_id=? AND investigation_id=?").get(userId, investigationId).n || 0);
  const rows = db.prepare("SELECT evidence_id evidenceId, investigation_id investigationId, entity, source_name sourceName, source_url sourceUrl, collected_at collectedAt, detection_method detectionMethod, raw_reference rawReference, normalized_value normalizedValue, confidence, verification_status verificationStatus, created_at createdAt FROM evidence_log WHERE user_id=? AND investigation_id=? ORDER BY id LIMIT ? OFFSET ?").all(userId, investigationId, Math.min(200, Math.max(1, Number(limit) || 50)), Math.max(0, Number(offset) || 0)).map((r) => ({ ...r }));
  return { total, evidence: rows };
}
const findingKey = (f) => `${String(f.source || "").trim().toLowerCase()}\0${String(f.msg || "").trim().replace(/\s+/g, " ").toLowerCase()}`;
const timestamp = (n) => n == null ? null : new Date(Number(n)).toISOString();
function findingModules(source) {
  const s = String(source || "").toLowerCase();
  if (/shodan/.test(s)) return ["Ports & CVEs", "Exploited CVEs"];
  if (/cisa/.test(s)) return ["Exploited CVEs"];
  if (/openphish|urlhaus|threat feed/.test(s)) return ["Threat feeds"];
  if (/tls|http|set-cookie/.test(s)) return ["TLS & headers"];
  if (/cname|subdomain/.test(s)) return ["Subdomains"];
  if (/dns/.test(s)) return ["Domain & DNS", "Email security"];
  return [];
}
function decorateFindings(userId, report, { cached = false } = {}) {
  const findings = (report.risk && report.risk.findings) || [];
  const observedAt = report.generatedAt || new Date().toISOString();
  if (cached) {
    findings.forEach((f) => {
      f.firstSeenAt = f.firstSeenAt || f.collectedAt || observedAt;
      f.lastSeenAt = f.lastSeenAt || f.collectedAt || observedAt;
      f.freshness = "CACHED";
      f.availability = "CACHED";
    });
    report.unobservedFindings = report.unobservedFindings || [];
    return report;
  }

  const history = userId ? db.prepare(`SELECT msg, source, MAX(sev) sev, MAX(verification) verification, MAX(confidence) confidence,
      MAX(method) method, MAX(limitation) limitation, MAX(collected_at) collectedAt, MIN(created_at) firstSeenAt,
      MAX(created_at) lastSeenAt, MAX(finding_id) id FROM findings_log WHERE user_id=? AND domain=? GROUP BY msg, source`)
    .all(userId, report.domain).map((r) => ({ ...r, key: findingKey(r) })) : [];
  const byKey = new Map(history.map((f) => [f.key, f]));
  const currentKeys = new Set();
  findings.forEach((f) => {
    const key = findingKey(f), previous = byKey.get(key);
    currentKeys.add(key);
    f.firstSeenAt = previous ? timestamp(previous.firstSeenAt) : (f.collectedAt || observedAt);
    f.lastSeenAt = observedAt;
    f.freshness = previous ? "RECURRING" : "NEW";
    f.availability = "OBSERVED";
  });

  const evidence = report.evidence || [];
  report.unobservedFindings = history.filter((f) => !currentKeys.has(f.key)).map((f) => {
    const modules = findingModules(f.source), rows = evidence.filter((e) => modules.includes(e.module));
    const unavailable = rows.some((e) => e.classification === "SOURCE UNAVAILABLE" || /^(failed|blocked|not run)/i.test(String(e.status || "")));
    const freshness = unavailable ? "UNAVAILABLE" : "NOT OBSERVED";
    return {
      id: f.id || null, sev: f.sev, verification: f.verification, msg: f.msg, source: f.source, confidence: f.confidence,
      method: f.method, limitation: f.limitation, collectedAt: f.collectedAt, firstSeenAt: timestamp(f.firstSeenAt),
      lastSeenAt: timestamp(f.lastSeenAt), freshness, availability: unavailable ? "UNAVAILABLE" : "NOT OBSERVED",
      note: unavailable ? "The relevant source was unavailable in this scan; the previous observation is not cleared." : "This finding was not returned in the latest scan; this alone does not prove remediation.",
    };
  });
  return report;
}
const SEVRANK = "CASE sev WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END";
function findingsList(userId, { limit = 20, offset = 0, sev, ver, q } = {}) {
  const w = ["user_id=?"], a = [userId]; if (sev) { w.push("sev=?"); a.push(String(sev)); } if (ver) { w.push("verification=?"); a.push(String(ver)); } if (q) { w.push("(finding_id LIKE ? OR msg LIKE ? OR source LIKE ?)"); const p = "%" + String(q).slice(0, 60).replace(/[%_]/g, "") + "%"; a.push(p, p, p); }
  const where = w.join(" AND "), total = Object.assign({}, db.prepare("SELECT COUNT(*) n FROM findings_log WHERE " + where).get(...a)).n;
  const rows = db.prepare(`SELECT finding_id id, sev, verification, msg, source, confidence, method, limitation, domain, investigation_id investigationId, collected_at collectedAt, verified_at verifiedAt, first_seen_at firstSeenAt, last_seen_at lastSeenAt, freshness, availability, created_at createdAt FROM findings_log WHERE ${where} ORDER BY created_at DESC, ${SEVRANK}, id LIMIT ? OFFSET ?`).all(...a, Math.min(100, Math.max(1, limit | 0)), Math.max(0, offset | 0)).map((r) => ({ ...r }));
  return { total, findings: rows };
}
module.exports = { record, dashboard, recordRuns, audit, auditList, sourceHealth, recordInvestigation, recordEvidence, evidenceList, decorateFindings, findingsList };
