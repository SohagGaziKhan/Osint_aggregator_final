const axios = require("axios");
const { safe } = require("./util");
let feed = null, at = 0;

/** OpenPhish community feed (free, no key): any phishing URL hosted on this domain or its subdomains. */
async function openPhish(domain) {
  if (!feed || Date.now() - at > 36e5) {
    feed = String((await axios.get("https://openphish.com/feed.txt", { timeout: 20000, responseType: "text" })).data).split("\n").filter(Boolean);
    at = Date.now();
  }
  const hits = feed.filter((u) => { try { const h = new URL(u).hostname; return h === domain || h.endsWith("." + domain); } catch { return false; } });
  return { feedSize: feed.length, hits: hits.slice(0, 20) };
}

/** URLhaus needs a free abuse.ch Auth-Key; enabled only when URLHAUS_KEY is set. */
async function urlhaus(domain) {
  const key = process.env.URLHAUS_KEY;
  if (!key) return { skipped: "Set URLHAUS_KEY (free abuse.ch Auth-Key) to enable" };
  const r = await axios.post("https://urlhaus-api.abuse.ch/v1/host/", new URLSearchParams({ host: domain }), { headers: { "Auth-Key": key }, timeout: 15000 });
  return { status: r.data.query_status, urls: Number(r.data.url_count) || 0 };
}
const threatIntel = async (domain) => ({ openphish: await safe(openPhish(domain)), urlhaus: await safe(urlhaus(domain)) });
module.exports = { threatIntel };
