const axios = require("axios");
/** Company name -> official website(s) via Wikidata (free, no key). Only finds companies that have a Wikidata entry with an official website. */
async function companyLookup(raw) {
  const name = String(raw || "").trim().slice(0, 80);
  if (name.length < 2) throw Object.assign(new Error("Enter at least 2 characters."), { status: 400 });
  const api = "https://www.wikidata.org/w/api.php";
  const s = await axios.get(api, { params: { action: "wbsearchentities", search: name, language: "en", type: "item", limit: 8, format: "json", origin: "*" }, timeout: 12000 });
  const ids = ((s.data || {}).search || []).map((x) => x.id);
  if (!ids.length) return [];
  const e = await axios.get(api, { params: { action: "wbgetentities", ids: ids.join("|"), props: "claims|labels|descriptions", languages: "en", format: "json", origin: "*" }, timeout: 12000 });
  return ids.map((id) => {
    const en = ((e.data || {}).entities || {})[id] || {};
    const sites = ((en.claims || {}).P856 || []).map((c) => ((c.mainsnak || {}).datavalue || {}).value).filter((u) => /^https?:\/\//.test(u || ""));
    const websites = [...new Set(sites)].slice(0, 3).map((u) => { try { return { url: u, domain: new URL(u).hostname.replace(/^www\./, "") }; } catch { return null; } }).filter(Boolean);
    return { name: ((en.labels || {}).en || {}).value || id, description: ((en.descriptions || {}).en || {}).value || "", websites, wikidata: `https://www.wikidata.org/wiki/${id}` };
  }).filter((x) => x.websites.length);
}
module.exports = { companyLookup };
