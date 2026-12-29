// Prompt section 8 vocabulary: VERIFIED, UNVERIFIED, NOT FOUND, FAILED, PARTIAL, SOURCE UNAVAILABLE.
// Derived from a collector's real outcome (documented rule, not an independent audit):
//  - could not reach the source (blocked, rate limited, timeout, DNS/network error) -> SOURCE UNAVAILABLE; other errors -> FAILED
//  - reached the source but nothing came back -> NOT FOUND (this does NOT mean the information does not exist)
//  - some commands/sources worked and some did not -> PARTIAL
//  - data collected: VERIFIED only when WE observed it directly (our own DNS/TLS/HTTP checks); data from third-party indexes or
//    self-published claims -> UNVERIFIED
const DIRECT = new Set(["Domain & DNS", "TLS & headers", "Email security"]);
const UNREACHABLE = /blocked|rate.?limit|429|403|unavailable|timed? ?out|ETIMEDOUT|ENOTFOUND|ECONN|EAI_AGAIN|DNS lookup failed/i;
function classify(e) {
  const s = String((e && e.status) || "");
  if (/^(failed|blocked)/i.test(s)) return UNREACHABLE.test(s) ? "SOURCE UNAVAILABLE" : "FAILED";
  if (/^not run/i.test(s)) return "FAILED"; // prerequisite missing: nothing was checked, so never NOT FOUND and never VERIFIED
  if (/no data/i.test(s)) return "NOT FOUND";
  if (/partial|some (commands|sources)/i.test(s)) return "PARTIAL";
  if (/^ok/i.test(s)) return DIRECT.has(e.module) ? "VERIFIED" : "UNVERIFIED";
  return "UNVERIFIED";
}
module.exports = { classify, DIRECT };
