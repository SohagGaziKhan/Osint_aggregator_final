const dns = require("dns").promises;
const { pool } = require("./util");
const HOMO = [["o", "0"], ["l", "1"], ["i", "l"], ["e", "3"], ["a", "4"], ["m", "rn"]];

function variants(domain) {
  const [name, ...rest] = domain.split("."); const tld = rest.join(".");
  const set = new Set();
  for (let i = 0; i < name.length; i++) {
    set.add(name.slice(0, i) + name.slice(i + 1));
    if (i < name.length - 1) set.add(name.slice(0, i) + name[i + 1] + name[i] + name.slice(i + 2));
    set.add(name.slice(0, i) + name[i] + name[i] + name.slice(i + 1));
    for (const [a, b] of HOMO) if (name[i] === a) set.add(name.slice(0, i) + b + name.slice(i + 1));
  }
  if (name.length > 3) { const m = name.length >> 1; set.add(name.slice(0, m) + "-" + name.slice(m)); }
  const out = [...set].filter((v) => v && v !== name && /^[a-z0-9-]+$/.test(v) && !v.startsWith("-") && !v.endsWith("-")).map((v) => `${v}.${tld}`);
  for (const t of ["com", "net", "org", "co", "io"]) if (t !== tld) out.push(`${name}.${t}`);
  return out.slice(0, 60);
}

/** Lookalike domains that currently resolve (public DNS queries only; the target is never contacted). */
async function typosquats(domain) {
  const r = await pool(variants(domain), 15, async (d) => { try { return { domain: d, ips: await dns.resolve4(d) }; } catch { return null; } });
  return r.filter(Boolean);
}
module.exports = { typosquats, variants };
