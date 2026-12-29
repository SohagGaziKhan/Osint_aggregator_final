// Per-visitor quota + report cache, persisted in DATA_DIR so a restart does not reset them.
// Env: RATE_LIMIT (3), RATE_WINDOW_MIN (60), CACHE_TTL_HOURS (24), DATA_DIR (./data).
const fs = require("fs"), path = require("path"), crypto = require("crypto");
const MAX = Math.max(1, +process.env.RATE_LIMIT || 3);
const WINDOW = Math.max(1, +process.env.RATE_WINDOW_MIN || 60) * 60000;
const TTL = Math.max(1, +process.env.CACHE_TTL_HOURS || 24) * 36e5;
const DIR = process.env.DATA_DIR || path.join(__dirname, "..", "data"), CACHE = path.join(DIR, "cache"), FILE = path.join(DIR, "limiter.json");
fs.mkdirSync(CACHE, { recursive: true });

let state = { salt: crypto.randomBytes(16).toString("hex"), hits: {} };
try { const s = JSON.parse(fs.readFileSync(FILE, "utf8")); if (s && s.salt && s.hits) state = s; } catch {}
const key = (ip) => crypto.createHash("sha256").update(state.salt + ip).digest("hex").slice(0, 32); // IPs are never stored in clear
let timer = null;
function flush() { clearTimeout(timer); timer = null; try { fs.writeFileSync(FILE + ".tmp", JSON.stringify(state)); fs.renameSync(FILE + ".tmp", FILE); } catch {} }
const save = () => { if (!timer) { timer = setTimeout(flush, 500); timer.unref(); } };
function live(k) { const now = Date.now(), a = (state.hits[k] || []).filter((t) => now - t < WINDOW); a.length ? (state.hits[k] = a) : delete state.hits[k]; return a; }

function status(ip) {
  const a = live(key(ip));
  return { limit: MAX, remaining: Math.max(0, MAX - a.length), resetInSec: a.length ? Math.ceil((a[0] + WINDOW - Date.now()) / 1000) : 0, windowMin: WINDOW / 60000 };
}
function consume(ip) { const k = key(ip), a = live(k); a.push(Date.now()); state.hits[k] = a; save(); }
function refund(ip) { const k = key(ip), a = live(k); a.pop(); a.length ? (state.hits[k] = a) : delete state.hits[k]; save(); }

const cfile = (d) => path.join(CACHE, d.replace(/[^a-z0-9.-]/g, "_") + ".json");
const mem = new Map();
/** Returns {report, at, expiresAt} while the cached report is younger than the TTL; expired entries are deleted. */
function getCached(domain) {
  if (!domain) return null;
  let c = mem.get(domain);
  if (!c) { try { c = JSON.parse(fs.readFileSync(cfile(domain), "utf8")); } catch { return null; } }
  if (Date.now() - c.at >= TTL) { mem.delete(domain); try { fs.unlinkSync(cfile(domain)); } catch {} return null; }
  mem.set(domain, c);
  return { report: c.report, at: c.at, expiresAt: c.at + TTL };
}
function setCached(domain, report) {
  const c = { at: Date.now(), report }; mem.set(domain, c); if (mem.size > 50) mem.delete(mem.keys().next().value);
  try { fs.writeFileSync(cfile(domain) + ".tmp", JSON.stringify(c)); fs.renameSync(cfile(domain) + ".tmp", cfile(domain)); } catch {}
}
function sweep() {
  const now = Date.now(); Object.keys(state.hits).forEach(live);
  try { for (const f of fs.readdirSync(CACHE)) { const p = path.join(CACHE, f); try { if (f.endsWith(".json") && now - fs.statSync(p).mtimeMs >= TTL) fs.unlinkSync(p); } catch {} } } catch {}
  save();
}
sweep(); setInterval(sweep, 36e5).unref();
module.exports = { status, consume, refund, getCached, setCached, flush, TTL };
