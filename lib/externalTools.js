// OPT-IN external tools: Subfinder, Amass (passive), theHarvester, SpiderFoot (passive use case), Recon-ng.
// Enabled only when EXTERNAL_TOOLS lists them (e.g. EXTERNAL_TOOLS=subfinder,amass,theharvester,spiderfoot,reconng) AND the binary exists.
// Safety: execFile with an argument array (no shell), strict domain check, timeouts, output caps, temp dir cleanup.
// Output is UNTRUSTED text: we extract only hostnames/emails that belong to the target and ignore everything else.
const { execFile } = require("child_process"), fs = require("fs"), os = require("os"), path = require("path");
const envSafe = (v, re, d) => (v && re.test(v) ? v : d);
const CMD = /^[\w./\\:+-]+$/;
const HARV_SRC = () => envSafe(process.env.THEHARVESTER_SOURCES, /^[a-z0-9,_-]+$/i, "crtsh,otx,hackertarget,rapiddns");
const RECON_MODS = () => envSafe(process.env.RECONNG_MODULES, /^[a-z0-9_\/,-]+$/i, "recon/domains-hosts/hackertarget,recon/domains-hosts/certificate_transparency").split(",");
const TOOLS = {
  subfinder: { label: "Subfinder", timeout: 90000, cmds: (d) => [["subfinder", ["-d", d, "-silent"]]] },
  amass: { label: "Amass (passive)", timeout: 90000, cmds: (d) => [["amass", ["enum", "-passive", "-d", d, "-nocolor"]]] },
  theharvester: { label: "theHarvester", timeout: 120000, file: "out.json",
    cmds: (d, tmp) => [[envSafe(process.env.THEHARVESTER_CMD, CMD, "theHarvester"), ["-d", d, "-b", HARV_SRC(), "-l", "200", "-f", path.join(tmp, "out")]]] },
  spiderfoot: { label: "SpiderFoot (passive)", timeout: 300000,
    cmds: (d) => { const c = envSafe(process.env.SPIDERFOOT_CMD, CMD, "spiderfoot"), a = ["-s", d, "-u", "passive", "-F", "INTERNET_NAME,EMAILADDR", "-o", "json", "-q"]; return [c.endsWith(".py") ? ["python3", [c, ...a]] : [c, a]]; } },
  reconng: { label: "Recon-ng", timeout: 120000, cmds: (d) => RECON_MODS().map((m) => ["recon-cli", ["-w", "softinza", "-m", m, "-o", "SOURCE=" + d, "-x"]]) },
};
const norm = (s) => String(s).trim().toLowerCase().replace(/[^a-z0-9]/g, "");
const enabled = () => [...new Set((process.env.EXTERNAL_TOOLS || "").split(",").map(norm).filter((s) => TOOLS[s]))];
const SAFE = /^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$/;
const BLOCK = /captcha|unusual traffic|automated quer|too many requests|rate.?limit|\b429\b|\b403\b|access denied|temporarily blocked|been blocked/i;
const EM = /[a-z0-9._%+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,63}/g;
function extract(text, domain) {
  const t = String(text || "").toLowerCase(), under = (n) => n === domain || n.endsWith("." + domain);
  const emails = [...new Set(t.match(EM) || [])].filter((e) => under(e.split("@")[1])).slice(0, 100);
  const hosts = [...new Set(t.replace(EM, " ").match(/[a-z0-9*_.-]+\.[a-z]{2,63}/g) || [])].filter((n) => !n.includes("*") && under(n));
  return { hosts, emails };
}
const exec1 = (bin, args, timeout) => new Promise((res) => execFile(bin, args, { timeout, maxBuffer: 5 * 1024 * 1024, windowsHide: true }, (err, out, errOut) => res({ err, out: String(out || "") + "\n" + String(errOut || "") })));
async function run(id, domain) {
  const t = TOOLS[id]; if (!t || !SAFE.test(domain)) return { id, status: "skipped", names: [], emails: [] };
  const BK = require("./breaker"), key = "tool:" + id; if (!BK.allow(key)) return { id, label: t.label, status: `skipped: circuit open (retry in ${BK.retryIn(key)}s)`, names: [], emails: [] };
  const tmp = t.file ? fs.mkdtempSync(path.join(os.tmpdir(), "sfz-")) : null; let text = "", ok = 0, missing = 0, killed = 0, total = 0;
  try {
    for (const [bin, args] of t.cmds(domain, tmp)) { total++; const r = await exec1(bin, args, +process.env.EXTERNAL_TOOL_TIMEOUT_MS || t.timeout); text += "\n" + r.out;
      if (r.err && r.err.code === "ENOENT") missing++; else if (r.err && r.err.killed) killed++; else if (!r.err) ok++; }
    if (tmp && fs.existsSync(path.join(tmp, t.file))) text += "\n" + fs.readFileSync(path.join(tmp, t.file), "utf8").slice(0, 5 * 1024 * 1024);
  } finally { if (tmp) fs.rmSync(tmp, { recursive: true, force: true }); }
  const { hosts, emails } = extract(text, domain);
  const blocked = BLOCK.test(text.replace(/[a-z0-9*_.-]+\.[a-z]{2,63}/gi, " "));
  const status = missing === total ? "not installed" : blocked && !hosts.length && !emails.length ? "blocked (a source or search engine refused automated queries)"
    : ok ? "ok" + (ok < total ? " (some commands failed)" : "") + (blocked ? " (some sources blocked)" : "") : killed ? "timed out" + (hosts.length ? " (partial output)" : "") : "failed";
  if (status === "not installed") { /* not a failure of a source */ } else if (/^(ok)/.test(status)) BK.success(key); else BK.failure(key);
  return { id, label: t.label, status, names: hosts, emails };
}
const LAST = new Map();
async function runEnabled(domain) { const results = await Promise.all(enabled().map((id) => run(id, domain))); LAST.set(domain, { at: Date.now(), results }); return results; }
function addResult(domain, r) { const e = LAST.get(domain) || { at: Date.now(), results: [] }; e.results.push(r); LAST.set(domain, e); }
function takeResults(domain) { // consumed once by the report builder
  const e = LAST.get(domain); LAST.delete(domain); if (!e || Date.now() - e.at > 10 * 60000) return { tools: [], emails: [] };
  const m = {}; e.results.forEach((r) => r.emails.forEach((x) => (m[x] = m[x] || []).push(r.label)));
  return { tools: e.results.map((r) => ({ id: r.id, label: r.label || r.id, status: r.status, hosts: r.names.length, emails: r.emails.length, detail: r.detail, reason: r.reason })), emails: Object.entries(m).map(([email, sources]) => ({ email, sources })) };
}
module.exports = { enabled, run, runEnabled, addResult, takeResults, extract, TOOLS };
