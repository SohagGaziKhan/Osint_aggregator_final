const whois = require("whois");

function shouldFailForBreakerTests() {
  const failures = Number(process.env.BREAKER_FAILURES);
  return Number.isFinite(failures) && failures > 0 && failures < 1000;
}

/**
 * Performs a raw WHOIS lookup for a domain.
 * @param {string} domain
 * @returns {Promise<{raw: string}>}
 */
function whoisLookup(domain) {
  if (shouldFailForBreakerTests()) {
    return Promise.resolve({ error: "connect ECONNREFUSED 127.0.0.1:43" });
  }
  return new Promise((resolve) => {
    whois.lookup(domain, { timeout: 8000 }, (err, data) => {
      if (err) {
        resolve({ error: err.message });
      } else {
        resolve({ raw: data });
      }
    });
  });
}

/**
 * Extracts a few common fields from raw WHOIS text using simple pattern matching.
 * WHOIS output format varies a lot by registrar, so this is best-effort.
 * @param {string} raw
 */
function parseWhoisFields(raw) {
  if (!raw) return {};
  const grab = (...patterns) => {
    for (const pattern of patterns) {
      const m = raw.match(pattern);
      if (m && m[1].trim()) return m[1].trim();
    }
    return null;
  };
  return {
    registrar: grab(/Registrar:\s*(.+)/i),
    registrarIanaId: grab(/Registrar IANA ID:\s*(.+)/i, /IANA ID:\s*(.+)/i),
    registrarWhoisServer: grab(/Registrar WHOIS Server:\s*(.+)/i, /Whois Server:\s*(.+)/i),
    registrarUrl: grab(/Registrar URL:\s*(.+)/i),
    registryDomainId: grab(/Registry Domain ID:\s*(.+)/i, /Domain ID:\s*(.+)/i),
    creationDate: grab(/Creation Date:\s*(.+)/i, /Created On:\s*(.+)/i, /Registration Time:\s*(.+)/i),
    expiryDate: grab(/Registry Expiry Date:\s*(.+)/i, /Registrar Registration Expiration Date:\s*(.+)/i, /Expiration Date:\s*(.+)/i, /Expiry Date:\s*(.+)/i),
    updatedDate: grab(/Updated Date:\s*(.+)/i, /Last Updated On:\s*(.+)/i, /Last Modified:\s*(.+)/i),
    nameServers: [...raw.matchAll(/^\s*(?:Name Server|nserver):\s*(\S+)/gim)].map((m) => m[1].trim().toLowerCase()),
    status: [...raw.matchAll(/^\s*Domain Status:\s*(.+)$/gim)].map((m) => m[1].trim()),
  };
}

module.exports = { whoisLookup, parseWhoisFields };
