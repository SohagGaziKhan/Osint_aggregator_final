const test = require('node:test');
const assert = require('node:assert/strict');
const { buildModuleResults, STATES, validateModuleResults } = require('../lib/moduleResults');

test('module result contract always returns the sixteen real-data modules', () => {
  const report = {
    domain: 'example.org', generatedAt: '2026-01-01T00:00:00.000Z', investigationId: 'INV-TEST',
    rdap: { registrar: 'Example Registrar' }, whois: {}, dns: { A: ['93.184.216.34'] },
    subdomainStatus: [{ name: 'www.example.org' }], subdomainDiscoveredCount: 1, subdomainCheckedCount: 1,
    profile: { social: [], company: { emails: ['security@example.org'] } }, wayback: { total: 2 },
    ssl: { issuer: 'Example CA' }, securityHeaders: { score: '2/6' }, technologies: [{ name: 'Example CMS' }],
    googleDorks: [{ query: 'site:example.org' }], owasp: [], dnsSecurity: [], cves: [], graph: { nodes: [], edges: [] },
    threat: { openphish: { hits: [] } }, evidence: [{ module: 'Domain & DNS', status: 'ok', evidenceId: 'E-001' }],
    risk: { findings: [] },
  };
  const modules = buildModuleResults(report);
  assert.equal(modules.length, 16);
  assert.deepEqual(modules.map((m) => m.module), ['domain', 'subdomains', 'contacts', 'social', 'historical', 'security', 'technology', 'search', 'owasp', 'dns-security', 'cve', 'graph', 'google-dorking', 'threat', 'evidence', 'reports']);
  for (const m of modules) {
    assert.ok(STATES.has(m.status));
    assert.equal(m.collectedAt, report.generatedAt);
    assert.ok(Array.isArray(m.errors));
    assert.ok(Object.hasOwn(m, 'coverage'));
  }
  assert.deepEqual(modules[14].evidenceIds, ['E-001']);
});

test('source failures become unavailable and are not reported as completed', () => {
  const modules = buildModuleResults({ generatedAt: new Date().toISOString(), subdomainsError: 'rate limited', evidence: [], googleDorks: [] });
  assert.equal(modules.find((m) => m.module === 'subdomains').status, 'Unavailable');
  assert.equal(modules.find((m) => m.module === 'technology').status, 'Not Found');
  assert.equal(modules.find((m) => m.module === 'owasp').status, 'Not Assessable');
});

test('module contract validator detects malformed engine output', () => {
  const report = { generatedAt: new Date().toISOString(), evidence: [], googleDorks: [] };
  const modules = buildModuleResults(report);
  assert.deepEqual(validateModuleResults(modules), []);
  const broken = modules.slice(0, 15);
  broken[0] = { ...broken[0], status: 'invented-state' };
  assert.ok(validateModuleResults(broken).some(e => /expected 16|invalid status/.test(e)));
});
