// SQLite: better-sqlite3 if installed, otherwise Node's built-in node:sqlite (Node 22.5+). One file, no database server.
const fs = require("fs"), path = require("path");
const DIR = process.env.DATA_DIR || path.join(__dirname, "..", "data");
fs.mkdirSync(DIR, { recursive: true });
const file = path.join(DIR, "softinza.db");
let db;
// Open with better-sqlite3 first. The native binary can load fine on require() yet fail on first use
// (for example a node_modules folder copied from macOS to Linux), so the fallback must wrap the open call too.
try { const D = require("better-sqlite3"); db = new D(file); }
catch (e1) {
  try { const { DatabaseSync } = require("node:sqlite"); db = new DatabaseSync(file); }
  catch { throw new Error("No usable SQLite driver. Run `npm install` (better-sqlite3) or use Node 22.5+ for the built-in driver. First error: " + e1.message); }
}
db.exec(`PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT, pass TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, token_hash TEXT UNIQUE NOT NULL, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, domain TEXT, kind TEXT NOT NULL, status TEXT NOT NULL, risk TEXT, findings INTEGER NOT NULL DEFAULT 0, cached INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_scans_user_time ON scans (user_id, created_at);
CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, domain TEXT NOT NULL, risk TEXT, created_at INTEGER NOT NULL, data BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS idx_reports_user ON reports (user_id, created_at DESC);`);
for (const c of ["high", "medium", "low", "partial", "verified"]) { try { db.exec(`ALTER TABLE scans ADD COLUMN ${c} INTEGER NOT NULL DEFAULT 0`); } catch { /* column already exists */ } }
db.exec(`CREATE TABLE IF NOT EXISTS collector_runs (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, investigation_id TEXT, domain TEXT, collector TEXT NOT NULL, ok INTEGER NOT NULL, error TEXT, ms INTEGER, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_runs_user ON collector_runs (user_id, created_at);
CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE SET NULL, action TEXT NOT NULL, detail TEXT, ip_hash TEXT, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log (user_id, created_at);`);
db.exec(`CREATE TABLE IF NOT EXISTS investigations (investigation_id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, domain TEXT, status TEXT NOT NULL, started_at INTEGER, finished_at INTEGER, duration_ms INTEGER, findings INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_inv_user ON investigations (user_id, created_at);
CREATE TABLE IF NOT EXISTS findings_log (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, investigation_id TEXT, domain TEXT, finding_id TEXT, sev TEXT, verification TEXT, msg TEXT, source TEXT, confidence TEXT, method TEXT, limitation TEXT, collected_at TEXT, verified_at TEXT, first_seen_at TEXT, last_seen_at TEXT, freshness TEXT, availability TEXT, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_find_user ON findings_log (user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_find_user_domain ON findings_log (user_id, domain, created_at);
CREATE TABLE IF NOT EXISTS evidence_log (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, evidence_id TEXT NOT NULL, investigation_id TEXT, entity TEXT, source_name TEXT, source_url TEXT, collected_at TEXT, detection_method TEXT, raw_reference TEXT, normalized_value TEXT, confidence TEXT, verification_status TEXT, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_evidence_user_inv ON evidence_log (user_id, investigation_id, created_at);`);
const findingColumns = new Set(db.prepare("PRAGMA table_info(findings_log)").all().map((c) => c.name));
for (const [name, type] of [["first_seen_at", "TEXT"], ["last_seen_at", "TEXT"], ["freshness", "TEXT"], ["availability", "TEXT"]]) {
  if (!findingColumns.has(name)) db.exec(`ALTER TABLE findings_log ADD COLUMN ${name} ${type}`);
}
db.exec(`CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, domain TEXT NOT NULL, status TEXT NOT NULL, refresh INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, started_at INTEGER, finished_at INTEGER, done INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0, current_step TEXT, error TEXT, report_id INTEGER, investigation_id TEXT);
CREATE INDEX IF NOT EXISTS idx_jobs_user ON jobs (user_id, created_at);`);
module.exports = db;
