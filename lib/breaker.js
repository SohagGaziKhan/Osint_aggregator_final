// Circuit breaker for THIRD-PARTY sources. After N consecutive "could not reach it" failures the source is skipped for a cooldown,
// then one trial run is allowed (half-open): success closes it, failure re-opens it at once. State is in memory (resets on restart).
// Only reachability-type errors count (connection, timeout, 429, 5xx, blocked). A 404 or a parse error on one domain says nothing about the source.
const S = new Map();
const N = () => Math.max(1, +process.env.BREAKER_FAILURES || 3), COOL = () => Math.max(5, +process.env.BREAKER_COOLDOWN_SEC || 300) * 1000;
const GUARDED = new Set(["WHOIS", "RDAP", "Subdomains", "Wayback", "IP & ASN", "Archived URLs", "CISA KEV", "Threat feeds"]);
const REACH = /ECONN|ETIMEDOUT|ESOCKET|ENOTFOUND|EAI_AGAIN|timed? ?out|\b429\b|rate.?limit|\b5\d\d\b|blocked|hang up|unavailable/i;
const cur = (k) => S.get(k) || { fails: 0, openUntil: 0 };
const guarded = (k) => GUARDED.has(k) || String(k).startsWith("engine:") || String(k).startsWith("tool:");
const isOpen = (k, now = Date.now()) => { const s = cur(k); return s.fails >= N() && s.openUntil > now; };
const allow = (k, now = Date.now()) => !isOpen(k, now);
const retryIn = (k, now = Date.now()) => Math.max(0, Math.ceil((cur(k).openUntil - now) / 1000));
const failures = (k) => cur(k).fails;
const countable = (e) => REACH.test(String(e || ""));
const success = (k) => { S.delete(k); };
const failure = (k, now = Date.now()) => { const s = cur(k); s.fails++; if (s.fails >= N()) s.openUntil = now + COOL(); S.set(k, s); };
const snapshot = (now = Date.now()) => [...S.entries()].map(([k, s]) => ({ source: k, failures: s.fails, open: s.fails >= N() && s.openUntil > now, retryInSec: Math.max(0, Math.ceil((s.openUntil - now) / 1000)) }));
module.exports = { guarded, allow, isOpen, retryIn, failures, countable, success, failure, snapshot, reset: () => S.clear(), GUARDED };
