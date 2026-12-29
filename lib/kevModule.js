const axios = require("axios");
let cache = null, at = 0;
/** CISA Known Exploited Vulnerabilities catalog (free), cached 12h. */
async function getKev() {
  if (cache && Date.now() - at < 432e5) return cache;
  const r = await axios.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", { timeout: 25000 });
  cache = new Set((r.data.vulnerabilities || []).map((v) => v.cveID)); at = Date.now();
  return cache;
}
module.exports = { getKev };
