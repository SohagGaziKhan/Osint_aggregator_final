const crypto = require("crypto"), zlib = require("zlib"), { promisify } = require("util"), db = require("./db");
const transaction = require("./dbTransaction");
const scrypt = promisify(crypto.scrypt);
const SESSION_MS = 14 * 864e5, MAX_REPORTS = 30, OPT = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const sha = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
class AuthError extends Error { constructor(m, status = 400) { super(m); this.status = status; } }

async function hashPassword(pw) {
  const salt = crypto.randomBytes(16), h = await scrypt(pw, salt, 64, OPT);
  return `scrypt$${OPT.N}$${OPT.r}$${OPT.p}$${salt.toString("base64")}$${h.toString("base64")}`;
}
async function verifyPassword(pw, stored) {
  try {
    const [, N, r, p, s, h] = String(stored).split("$"), want = Buffer.from(h, "base64");
    const got = await scrypt(pw, Buffer.from(s, "base64"), want.length, { N: +N, r: +r, p: +p, maxmem: OPT.maxmem });
    return got.length === want.length && crypto.timingSafeEqual(got, want);
  } catch { return false; }
}
const DUMMY = hashPassword("dummy-password-used-for-timing-only");

const EMAIL = /^[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,}$/;
function cleanEmail(e) { e = String(e || "").trim().toLowerCase(); if (e.length > 254 || !EMAIL.test(e)) throw new AuthError("Enter a valid email address."); return e; }
function checkPassword(p) { p = String(p || ""); if (p.length < 8) throw new AuthError("Password must be at least 8 characters."); if (p.length > 128) throw new AuthError("Password is too long (max 128 characters)."); return p; }

// In-memory brute-force and sign-up throttles (reset on restart; accounts and sessions are in SQLite).
const fails = new Map(), signups = new Map();
const recent = (m, k, w) => (m.get(k) || []).filter((t) => Date.now() - t < w);
const bump = (m, k, w) => { const a = recent(m, k, w); a.push(Date.now()); m.set(k, a); };

async function register({ email, password, name, ip }) {
  if (process.env.ALLOW_SIGNUP === "0") throw new AuthError("Registration is closed.", 403);
  if (recent(signups, ip, 36e5).length >= 5) throw new AuthError("Too many sign-ups from this network. Try again later.", 429);
  email = cleanEmail(email); password = checkPassword(password); name = String(name || "").trim().slice(0, 60);
  if (db.prepare("SELECT 1 FROM users WHERE email = ?").get(email)) throw new AuthError("This email is already registered.", 409);
  const hash = await hashPassword(password);
  try { const r = db.prepare("INSERT INTO users (email, name, pass, created_at) VALUES (?, ?, ?, ?)").run(email, name, hash, Date.now()); bump(signups, ip, 36e5); return Number(r.lastInsertRowid); }
  catch { throw new AuthError("This email is already registered.", 409); }
}
async function login({ email, password, ip }) {
  email = String(email || "").trim().toLowerCase(); const key = ip + "|" + email;
  if (recent(fails, key, 9e5).length >= 8 || recent(fails, ip, 9e5).length >= 30) throw new AuthError("Too many attempts. Try again in 15 minutes.", 429);
  const u = db.prepare("SELECT id, pass FROM users WHERE email = ?").get(email);
  const ok = await verifyPassword(String(password || ""), u ? u.pass : await DUMMY); // same work whether or not the user exists
  if (!u || !ok) { bump(fails, key, 9e5); bump(fails, ip, 9e5); throw new AuthError("Invalid email or password.", 401); }
  fails.delete(key); return u.id;
}

function createSession(userId) {
  const token = crypto.randomBytes(32).toString("base64url");
  db.prepare("INSERT INTO sessions (user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?)").run(userId, sha(token), Date.now() + SESSION_MS, Date.now());
  return token;
}
function userFromToken(token) {
  if (!token) return null;
  const r = db.prepare("SELECT u.id, u.email, u.name, u.created_at AS createdAt, s.expires_at AS exp FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?").get(sha(token));
  if (!r) return null;
  if (r.exp < Date.now()) { db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(sha(token)); return null; }
  return { id: r.id, email: r.email, name: r.name, createdAt: r.createdAt };
}
const destroySession = (t) => { if (t) db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(sha(t)); };

async function changePassword(userId, current, next, keepToken) {
  const u = db.prepare("SELECT pass FROM users WHERE id = ?").get(userId);
  if (!u || !(await verifyPassword(String(current || ""), u.pass))) throw new AuthError("Current password is incorrect.", 401);
  next = checkPassword(next);
  const hash = await hashPassword(next);
  transaction(() => {
    db.prepare("UPDATE users SET pass = ? WHERE id = ?").run(hash, userId);
    db.prepare("DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?").run(userId, sha(keepToken || ""));
  });
}
const updateName = (userId, name) => { db.prepare("UPDATE users SET name = ? WHERE id = ?").run(String(name || "").trim().slice(0, 60), userId); };
async function deleteAccount(userId, password) {
  const u = db.prepare("SELECT pass FROM users WHERE id = ?").get(userId);
  if (!u || !(await verifyPassword(String(password || ""), u.pass))) throw new AuthError("Password is incorrect.", 401);
  db.prepare("DELETE FROM users WHERE id = ?").run(userId); // sessions and reports cascade
}

function saveReport(userId, report) {
  const data = zlib.gzipSync(Buffer.from(JSON.stringify(report)));
  return transaction(() => {
    const r = db.prepare("INSERT INTO reports (user_id, domain, risk, created_at, data) VALUES (?, ?, ?, ?, ?)").run(userId, report.domain, (report.risk && report.risk.level) || null, Date.now(), data);
    db.prepare("DELETE FROM reports WHERE user_id = ? AND id NOT IN (SELECT id FROM reports WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT ?)").run(userId, userId, MAX_REPORTS);
    return Number(r.lastInsertRowid);
  });
}
const listReports = (u) => db.prepare("SELECT id, domain, risk, created_at AS createdAt FROM reports WHERE user_id = ? ORDER BY created_at DESC, id DESC").all(u).map((x) => ({ ...x, kind: require("net").isIP(x.domain) ? "ip" : "domain" }));
function getReport(userId, id) { const r = db.prepare("SELECT data FROM reports WHERE id = ? AND user_id = ?").get(id, userId); return r ? JSON.parse(zlib.gunzipSync(Buffer.from(r.data)).toString()) : null; }
const deleteReport = (u, id) => Number(db.prepare("DELETE FROM reports WHERE id = ? AND user_id = ?").run(id, u).changes) > 0;

setInterval(() => { try { db.prepare("DELETE FROM sessions WHERE expires_at < ?").run(Date.now()); } catch {} }, 36e5).unref();
module.exports = { AuthError, register, login, createSession, userFromToken, destroySession, changePassword, updateName, deleteAccount, saveReport, listReports, getReport, deleteReport, hashPassword, verifyPassword, cleanEmail };
