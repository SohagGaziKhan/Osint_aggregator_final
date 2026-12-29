// Background scan jobs for signed-in users: a durable job row, an in-process FIFO queue and a small worker pool.
// A job keeps running if the browser tab is closed. Jobs cannot resume after a server restart: they are marked "interrupted".
// Quota: spent when the job is queued. A job cancelled while still WAITING gets it back (nothing ran); a running job that is cancelled does not
// (the collectors already started, otherwise start+cancel would bypass the limit). A job that fails is refunded by the caller, as for normal scans.
const crypto = require("crypto"), db = require("./db");
const CONC = () => Math.max(1, +process.env.JOB_CONCURRENCY || 2), MAXQ = () => Math.max(1, +process.env.JOB_QUEUE_MAX || 20), MAXU = () => Math.max(1, +process.env.JOB_MAX_ACTIVE || 3);
const live = new Map(), queue = []; let running = 0, deps = null;
const row = (id) => { const r = db.prepare("SELECT * FROM jobs WHERE id=?").get(id); return r ? { ...r } : null; };
const pub = (r) => r && { id: r.id, domain: r.domain, status: r.status, createdAt: r.created_at, startedAt: r.started_at, finishedAt: r.finished_at, done: r.done, failed: r.failed, current: r.current_step, error: r.error, reportId: r.report_id, investigationId: r.investigation_id, queuePosition: r.status === "queued" ? queue.indexOf(r.id) + 1 : 0 };
function init(d) {
  deps = d; const now = Date.now();
  db.prepare("UPDATE jobs SET status='interrupted', finished_at=?, error='The server restarted while this job was waiting or running. Its quota is not refunded.' WHERE status IN ('queued','running')").run(now);
  db.prepare("DELETE FROM jobs WHERE created_at < ?").run(now - 30 * 864e5);
}
const activeCount = (u) => Object.assign({}, db.prepare("SELECT COUNT(*) n FROM jobs WHERE user_id=? AND status IN ('queued','running')").get(u)).n;
function enqueue(userId, domain, refresh) {
  if (queue.length >= MAXQ()) return { error: "The scan queue is full. Please try again shortly.", status: 503 };
  if (activeCount(userId) >= MAXU()) return { error: `You already have ${MAXU()} background scans waiting or running.`, status: 429 };
  const id = crypto.randomBytes(8).toString("hex");
  db.prepare("INSERT INTO jobs (id, user_id, domain, status, refresh, created_at) VALUES (?,?,?,?,?,?)").run(id, userId, domain, "queued", refresh ? 1 : 0, Date.now());
  live.set(id, { cancelled: false }); queue.push(id); setImmediate(pump); return { job: pub(row(id)) };
}
function pump() { while (running < CONC() && queue.length) { const id = queue.shift(); running++; run(id).catch((e) => console.error("job crashed:", e.message)).finally(() => { running--; live.delete(id); pump(); }); } }
async function run(id) {
  const r = row(id), st = live.get(id) || { cancelled: false }; if (!r || r.status !== "queued") return;
  db.prepare("UPDATE jobs SET status='running', started_at=? WHERE id=?").run(Date.now(), id);
  try {
    const report = await deps.runRecon(r.domain, (name, ok) => { if (!st.cancelled) db.prepare("UPDATE jobs SET done=done+1, failed=failed+?, current_step=? WHERE id=?").run(ok ? 0 : 1, name, id); });
    if (st.cancelled) return deps.cancelled(r);
    const out = deps.finish(r.user_id, report);
    db.prepare("UPDATE jobs SET status='completed', finished_at=?, report_id=?, investigation_id=? WHERE id=?").run(Date.now(), out.reportId || null, report.investigationId || null, id);
  } catch (err) {
    if (st.cancelled) return deps.cancelled(r);
    deps.failed(r, err); db.prepare("UPDATE jobs SET status='failed', finished_at=?, error=? WHERE id=?").run(Date.now(), deps.message(err), id);
  }
}
const get = (userId, id) => { const r = row(id); return r && r.user_id === userId ? pub(r) : null; };
const list = (userId, n = 10) => db.prepare("SELECT * FROM jobs WHERE user_id=? ORDER BY created_at DESC LIMIT ?").all(userId, Math.min(50, n)).map((r) => pub({ ...r }));
function cancel(userId, id) {
  const r = row(id); if (!r || r.user_id !== userId) return null; if (!["queued", "running"].includes(r.status)) return { job: pub(r), already: true };
  const st = live.get(id); if (st) st.cancelled = true;
  db.prepare("UPDATE jobs SET status='cancelled', finished_at=? WHERE id=?").run(Date.now(), id);
  if (r.status === "queued") { const i = queue.indexOf(id); if (i >= 0) queue.splice(i, 1); deps.refund(userId); deps.cancelled(r); }
  return { job: pub(row(id)), refunded: r.status === "queued" };
}
module.exports = { init, enqueue, get, list, cancel, activeCount };
