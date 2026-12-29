const axios = require("axios");
const CDX = "https://web.archive.org/cdx/search/cdx";

const snap = (r) => ({
  date: `${r[0].slice(0, 4)}-${r[0].slice(4, 6)}-${r[0].slice(6, 8)}`,
  url: `https://web.archive.org/web/${r[0]}/${r[1]}`,
  original: r[1], statusCode: r[2] || null, digest: r[3] || null, mimeType: r[4] || null,
});

/** Lists Wayback Machine snapshots (one per month, HTTP 200 only). Free, no key. */
async function waybackSnapshots(domain) {
  const base = { url: domain, output: "json", fl: "timestamp,original,statuscode,digest,mimetype", filter: "statuscode:200" };
  const [list, latest] = await Promise.all([
    axios.get(CDX, { params: { ...base, collapse: "timestamp:6", limit: 500 }, timeout: 25000 }),
    axios.get(CDX, { params: { ...base, limit: -1 }, timeout: 25000 }),
  ]);
  const rows = (list.data || []).slice(1);
  const last = (latest.data || []).slice(1)[0];
  const step = Math.max(1, Math.floor(rows.length / 12));
  const first = rows[0] ? snap(rows[0]) : null, newest = last ? snap(last) : null;
  return {
    total: rows.length,
    first, last: newest,
    sample: rows.filter((_, i) => i % step === 0).slice(0, 12).map(snap),
    comparison: first && newest ? {
      from: first.date, to: newest.date, originalUrlChanged: first.original !== newest.original,
      digestChanged: Boolean(first.digest && newest.digest && first.digest !== newest.digest),
      statusChanged: first.statusCode !== newest.statusCode,
      assessment: first.digest && newest.digest && first.digest !== newest.digest ? "Archived content metadata changed between sampled snapshots." : "No content digest comparison available from the returned archive metadata.",
      limitation: "This is a CDX metadata comparison; it does not claim ownership, redesign, or business change without reviewing the archived pages.",
    } : { assessment: "Not enough archived snapshots for a before-and-after comparison.", limitation: "No historical comparison is inferred from a single or unavailable snapshot." },
  };
}
module.exports = { waybackSnapshots };

/** Historical URLs from the archive; surfaces ones that look sensitive (backups, configs, admin, api). */
async function waybackUrls(domain) {
  const res = await axios.get(CDX, {
    params: { url: domain, matchType: "domain", output: "json", fl: "original", collapse: "urlkey", filter: "statuscode:200", limit: 1000 },
    timeout: 25000,
  });
  const urls = (res.data || []).slice(1).map((r) => r[0]);
  const re = /\.(sql|bak|zip|tar|gz|env|log|conf|config|ini|old|backup|git)(\?|$)|admin|login|\/api\/|backup|upload|phpinfo|\.git\//i;
  return { total: urls.length, interesting: urls.filter((u) => re.test(u)).slice(0, 40) };
}
module.exports.waybackUrls = waybackUrls;
