const test = require('node:test');
const assert = require('node:assert/strict');
const { list } = require('../lib/sourceRegistry');

test('source registry exposes public source metadata without secret values', () => {
  process.env.URLHAUS_API_KEY = 'test-secret-do-not-return';
  process.env.EXTERNAL_TOOLS = 'subfinder';
  const sources = list();
  assert.ok(sources.length >= 15);
  assert.ok(sources.some(s => s.id === 'rdap'));
  assert.ok(sources.some(s => s.id === 'crt'));
  assert.ok(sources.some(s => s.id === 'threat'));
  for (const source of sources) {
    assert.ok(source.id && source.provider && source.endpoint);
    assert.ok(['configured', 'not configured'].includes(source.status));
    assert.equal(JSON.stringify(source).includes('test-secret-do-not-return'), false);
    assert.equal(Object.hasOwn(source, 'apiKey'), false);
    assert.equal(Object.hasOwn(source, 'token'), false);
  }
  delete process.env.URLHAUS_API_KEY;
  delete process.env.EXTERNAL_TOOLS;
});
