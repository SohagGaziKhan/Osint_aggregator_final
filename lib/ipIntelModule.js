const axios = require("axios");

/** ASN/prefix via RIPEstat + open ports/CVEs/hostnames via Shodan InternetDB. Both free, no API key. */
async function ipInfo(ip) {
  const [asn, db] = await Promise.allSettled([
    axios.get(`https://stat.ripe.net/data/prefix-overview/data.json?resource=${encodeURIComponent(ip)}`, { timeout: 10000 }),
    axios.get(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, { timeout: 10000 }),
  ]);
  const a = asn.status === "fulfilled" ? asn.value.data?.data : null;
  const s = db.status === "fulfilled" ? db.value.data : null; // 404 = no data for this IP
  return {
    ip,
    prefix: a?.resource || null,
    asns: (a?.asns || []).map((x) => ({ asn: `AS${x.asn}`, holder: x.holder })),
    ports: s?.ports || [], vulns: s?.vulns || [], hostnames: s?.hostnames || [],
    tags: s?.tags || [], cpes: s?.cpes || [],
  };
}

async function ipIntel(ips) {
  return Promise.all([...new Set(ips)].slice(0, 5).map(ipInfo));
}
module.exports = { ipIntel, ipInfo };
