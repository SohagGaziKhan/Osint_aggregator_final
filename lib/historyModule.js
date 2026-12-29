const fs = require("fs"), path = require("path");
const DIR = process.env.DATA_DIR || path.join(__dirname, "..", "data"); // same folder as the database and quota files

/** Saves this scan and diffs it against the previous one for the same domain (local JSON files). */
function diffAndSave(domain, cur) {
  fs.mkdirSync(DIR, { recursive: true });
  const file = path.join(DIR, `${domain}.json`);
  let prev = null;
  try { prev = JSON.parse(fs.readFileSync(file, "utf8")); } catch {}
  fs.writeFileSync(file, JSON.stringify(cur));
  if (!prev) return { first: true };
  const d = (a, b) => ({ added: b.filter((x) => !a.includes(x)), removed: a.filter((x) => !b.includes(x)) });
  return { first: false, since: prev.at, subdomains: d(prev.subdomains, cur.subdomains), ports: d(prev.ports, cur.ports), vulns: d(prev.vulns, cur.vulns) };
}
module.exports = { diffAndSave };
