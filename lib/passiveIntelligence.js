// Evidence-backed, passive-only intelligence projections.
// These helpers never perform active security testing or infer compromise.
const OWASP_2025 = [
  ['A01:2025', 'Broken Access Control'], ['A02:2025', 'Security Misconfiguration'],
  ['A03:2025', 'Software Supply Chain Failures'], ['A04:2025', 'Cryptographic Failures'],
  ['A05:2025', 'Injection'], ['A06:2025', 'Insecure Design'],
  ['A07:2025', 'Authentication Failures'], ['A08:2025', 'Software or Data Integrity Failures'],
  ['A09:2025', 'Security Logging & Alerting Failures'], ['A10:2025', 'Mishandling of Exceptional Conditions'],
];

function technologyIntelligence(website) {
  const evidence = Array.isArray(website && website.techEvidence) ? website.techEvidence : [];
  const values = Array.isArray(website && website.techStack) ? website.techStack : [];
  return values.map((value) => ({
    name: typeof value === 'string' ? value : value.name || value.technology || String(value),
    evidence: (evidence.find((x) => x.name === value) || {}).evidence || 'Public website HTML or response fingerprint',
    source: 'Target website',
    confidence: 'Unverified',
  }));
}

function owaspIntelligence(securityHeaders, ssl) {
  return OWASP_2025.map(([id, name]) => ({
    id, name,
    assessment: 'Not Assessable Through Passive Public-Source Investigation',
    observations: id === 'A02:2025' && securityHeaders && !securityHeaders.error
      ? ['Public security-header response was observed; missing controls are not proof of a vulnerability.'] : [],
    evidence: id === 'A02:2025' && securityHeaders && !securityHeaders.error ? 'Public HTTPS response' : null,
    sourceUrl: id === 'A02:2025' && ssl && ssl.url ? ssl.url : null,
    detectionMethod: 'Passive public-source observation only',
    confidence: 'Not assessed',
    limitation: 'Application-level testing, authentication bypass and exploitation were not performed.',
    officialReference: 'https://top10.owasp.org/',
  }));
}

function dnsSecurityIntelligence(dns, emailAuth, hardening, subdomainStatus) {
  const rows = [
    ['DNS Spoofing / Cache Poisoning', 'Not Assessable', 'Static public DNS records cannot prove poisoning.'],
    ['DNS Hijacking', 'Not Assessable', 'Ownership or unauthorized change cannot be established from a snapshot.'],
    ['DNS Amplification / Reflection Exposure', 'Not Assessable', 'No amplification or reflection testing is performed.'],
    ['DNS Tunneling Indicators', 'Not Assessable', 'Static records do not provide query-traffic analysis.'],
    ['DNS Rebinding Risk Indicators', 'Not Assessable', 'No browser or resolver behavior testing is performed.'],
    ['DNSSEC Validation / Configuration Issues', dns && (dns.DS || dns.DNSKEY) ? 'Observed Exposure' : 'Potential Indicator', dns && (dns.DS || dns.DNSKEY) ? 'DNSSEC-related records were returned.' : 'DNSSEC records were not observed; absence is not proof of attack.'],
    ['Dangling DNS Records / Potential Subdomain Takeover', (subdomainStatus || []).some((x) => x.takeover) ? 'Potential Indicator' : 'Not Assessable', 'Any takeover hint requires owner and provider verification.'],
    ['Unauthorized DNS Configuration Change Indicators', 'Not Assessable', 'A historical baseline or account audit is required.'],
    ['DNS Zone Transfer Exposure', 'Not Assessable', 'Zone-transfer testing is disabled by default.'],
    ['DNS Infrastructure Misconfiguration', emailAuth && (emailAuth.spf || emailAuth.dmarc) ? 'Observed Exposure' : 'Potential Indicator', 'Public mail-policy records were inspected where available.'],
  ];
  return rows.map(([threat, assessment, description]) => ({
    threat, assessment, description, evidence: { dns, emailAuth, hardening },
    detectionMethod: 'Passive DNS/public-record observation', confidence: assessment === 'Observed Exposure' ? 'Medium' : 'Low',
    mitigation: 'Verify with the authoritative DNS operator and apply provider guidance.',
  }));
}

function cveIntelligence(ipIntel, exploitedCves) {
  return (Array.isArray(ipIntel) ? ipIntel : []).flatMap((item) => (item.vulns || []).map((cve) => ({
    ip: item.ip, cve, knownExploited: (exploitedCves || []).includes(cve),
    status: 'Potential Match — Exact Version Requires Verification',
    confidence: 'Low', source: 'Public IP intelligence index',
    limitation: 'A public banner/index association does not prove the installed software version or exploitability.',
  })));
}

module.exports = { technologyIntelligence, owaspIntelligence, dnsSecurityIntelligence, cveIntelligence };
