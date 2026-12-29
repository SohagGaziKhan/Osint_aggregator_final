const axios = require("axios");

/** RDAP = modern, structured, free replacement for WHOIS (rdap.org bootstraps to the right registry). */
async function rdapLookup(domain) {
  const res = await axios.get(`https://rdap.org/domain/${domain}`, {
    timeout: 12000, headers: { Accept: "application/rdap+json" },
  });
  const d = res.data;
  const ev = (a) => (d.events || []).find((e) => e.eventAction === a)?.eventDate || null;
  const reg = (d.entities || []).find((e) => (e.roles || []).includes("registrar"));
  const registrar = reg?.vcardArray?.[1]?.find((x) => x[0] === "fn")?.[3] || null;
  const registrarIanaId = reg?.publicIds?.find((x) => /iana registrar id/i.test(x.type || ""))?.identifier || null;
  return {
    domainName: d.ldhName || null,
    registryDomainId: d.handle || null,
    registrar,
    registrarIanaId,
    registrarWhoisServer: d.port43 || null,
    created: ev("registration"),
    expires: ev("expiration"),
    updated: ev("last changed"),
    nameServers: (d.nameservers || []).map((n) => (n.ldhName || "").toLowerCase()),
    status: d.status || [],
    dnssec: d.secureDNS?.delegationSigned ?? null,
  };
}
module.exports = { rdapLookup };
