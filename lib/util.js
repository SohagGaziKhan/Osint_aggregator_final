/** A failing module must never break the whole report. */
const safe = (p) => Promise.resolve(p).catch((e) => ({ error: e.message }));
/** Run fn over items with at most n in flight. */
async function pool(items, n, fn) {
  const out = []; let i = 0;
  await Promise.all(Array.from({ length: n }, async () => {
    while (i < items.length) { const k = i++; out[k] = await fn(items[k]); }
  }));
  return out;
}
module.exports = { safe, pool };
