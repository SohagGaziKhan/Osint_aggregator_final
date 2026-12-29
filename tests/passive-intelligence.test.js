const test = require('node:test');
const assert = require('node:assert/strict');
const { technologyIntelligence, owaspIntelligence, dnsSecurityIntelligence, cveIntelligence } = require('../lib/passiveIntelligence');
const { extractPublicContacts } = require('../lib/profileModule');
const { extractWebsiteSignals } = require('../lib/websiteModule');

test('OWASP projection contains all ten 2025 categories and never marks them vulnerable', () => {
  const rows = owaspIntelligence({}, {});
  assert.equal(rows.length, 10);
  assert.equal(rows[0].id, 'A01:2025');
  assert.equal(rows.at(-1).id, 'A10:2025');
  assert.ok(rows.every((x) => x.assessment === 'Not Assessable Through Passive Public-Source Investigation'));
});

test('DNS security projection exposes defensive assessment states without active testing', () => {
  const rows = dnsSecurityIntelligence({ DS: ['digest'] }, { spf: 'observed' }, {}, [{ takeover: null }]);
  assert.equal(rows.length, 10);
  assert.ok(rows.some((x) => x.assessment === 'Observed Exposure'));
  assert.ok(rows.some((x) => x.assessment === 'Not Assessable'));
  assert.ok(rows.every((x) => x.detectionMethod === 'Passive DNS/public-record observation'));
  assert.ok(rows.every((x) => x.mitigation.includes('authoritative DNS operator')));
});

test('CVE projection labels public-index matches as requiring exact version verification', () => {
  const rows = cveIntelligence([{ ip: '203.0.113.10', vulns: ['CVE-2024-0001'] }], []);
  assert.deepEqual(rows[0], {
    ip: '203.0.113.10', cve: 'CVE-2024-0001', knownExploited: false,
    status: 'Potential Match — Exact Version Requires Verification', confidence: 'Low',
    source: 'Public IP intelligence index',
    limitation: 'A public banner/index association does not prove the installed software version or exploitability.',
  });
});

test('technology projection preserves public fingerprint provenance', () => {
  const rows = technologyIntelligence({ techStack: ['Express', { name: 'jQuery' }] });
  assert.deepEqual(rows.map((x) => x.name), ['Express', 'jQuery']);
  assert.ok(rows.every((x) => x.source === 'Target website' && x.confidence === 'Unverified'));
});

test('website signal extraction returns real metadata and evidence-backed technologies', () => {
  const html = `<!doctype html><html lang="bn"><head>
    <title>Example Portal</title><meta name="description" content="Public portal">
    <link rel="canonical" href="https://example.com/home"><link rel="icon" href="/favicon.ico">
    <script type="application/ld+json">{"@type":"Organization","name":"Example"}</script>
    <script src="/_next/static/app.js"></script></head><body>
    <h1>Example Portal</h1><h2>News</h2><a href="mailto:hello@example.com">Contact</a>
    <a href="https://github.com/example">GitHub</a></body></html>`;
  const r = extractWebsiteSignals(html, { server: 'cloudflare' });
  assert.equal(r.title, 'Example Portal');
  assert.equal(r.language, 'bn');
  assert.equal(r.canonical, 'https://example.com/home');
  assert.deepEqual(r.jsonLdTypes, ['Organization']);
  assert.deepEqual(r.headings, ['Example Portal', 'News']);
  assert.ok(r.emails.includes('hello@example.com'));
  assert.equal(r.socialLinks.GitHub, 'github.com/example');
  assert.ok(r.techStack.includes('Next.js'));
  assert.ok(r.techEvidence.some((x) => x.name === 'Next.js' && /fingerprint/.test(x.evidence)));
  assert.ok(r.techStack.includes('Cloudflare'));
});
test('public contact extraction keeps discovery URLs and never generates addresses', () => {
  const out = extractPublicContacts('<a href="mailto:security@example.org">Email</a><a href="tel:+88012345678">Call</a><p>team@example.org docs.example.org</p>', 'https://example.org/contact', 'example.org');
  assert.ok(out.emails.some(x => x.value === 'security@example.org' && x.sourceUrl.endsWith('/contact')));
  assert.ok(out.emails.some(x => x.value === 'team@example.org'));
  assert.ok(out.phones.some(x => x.value.includes('+880')));
  assert.ok(out.fqdns.some(x => x.value === 'docs.example.org'));
  assert.equal(out.emails.some(x => x.value === 'first.last@example.org'), false);
});
