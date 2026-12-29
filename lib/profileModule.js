const axios = require("axios");
const cheerio = require("cheerio");
const { pool } = require("./util");
const UA = { "User-Agent": "Mozilla/5.0 (compatible; OSINTAggregatorBot/2.2)" };
const PAGE = { about: /about|who-we-are|company/i, contact: /contact/i, team: /team|people|leadership/i, services: /services|solutions|products/i, careers: /careers|jobs/i, press: /press|news|media/i, privacy: /privacy/i, terms: /terms|tos/i, blog: /blog|articles/i, docs: /docs|documentation|help|support/i, changelog: /changelog|release/i };
const CRAWL_PATHS = ["/about", "/about-us", "/company", "/contact", "/contact-us", "/support", "/help", "/team", "/management", "/leadership", "/staff", "/careers", "/press", "/media"];

function platformOf(u) {
  const h = u.hostname.replace(/^www\./, ""), p = u.pathname;
  if (/(^|\.)facebook\.com$/.test(h) && /^\/(?!sharer|share|tr|dialog|plugins)[\w.-]+/.test(p)) return "facebook";
  if (h === "instagram.com" && /^\/[\w.]+\/?$/.test(p) && !/^\/(p|reel|explore)\//.test(p)) return "instagram";
  if (h.endsWith("linkedin.com") && /^\/(company|school|showcase)\//.test(p)) return "linkedin";
  if (/^(m\.)?youtube\.com$/.test(h) && /^\/(@|c\/|channel\/|user\/)/.test(p)) return "youtube";
  if (h === "tiktok.com" && p.startsWith("/@")) return "tiktok";
  if ((h === "x.com" || h === "twitter.com") && /^\/(?!intent|share|home|i\/)\w+\/?$/.test(p)) return "x";
  if (h === "github.com" && /^\/[\w-]+\/?$/.test(p)) return "github";
  if (/(^|\.)pinterest\./.test(h) && /^\/[\w-]+\/?$/.test(p)) return "pinterest";
  return null;
}

/** Step 3 of social discovery: does the profile open, and does it mention the domain? */
async function verify(p, domain) {
  try {
    const r = await axios.get(p.url, { timeout: 8000, maxRedirects: 3, validateStatus: () => true, maxContentLength: 2e6, headers: UA, responseType: "text" });
    const wall = [401, 403, 429, 999].includes(r.status);
    p.reachable = wall ? null : r.status < 400; // null = login/bot wall, cannot tell
    p.mentionsDomain = !wall && String(r.data).toLowerCase().includes(domain);
  } catch { p.reachable = null; p.mentionsDomain = false; }
  p.confidence = p.onSite ? "Officially linked" : p.mentionsDomain ? "Strong match" : "Unverified";
  return p;
}

/** Step 2 (public source, API-friendly): GitHub user named like the brand whose public blog/bio mentions the domain. */
async function githubGuess(brand, domain) {
  const r = await axios.get(`https://api.github.com/users/${encodeURIComponent(brand)}`, { timeout: 8000, validateStatus: () => true, headers: UA });
  if (r.status !== 200) return null;
  const d = r.data, hit = [d.blog, d.email, d.bio].filter(Boolean).join(" ").toLowerCase().includes(domain);
  return { platform: "github", url: d.html_url, onSite: false, guessed: true, reachable: true, mentionsDomain: hit, confidence: hit ? "Strong match" : "Unverified" };
}

function extractPublicContacts(html, sourceUrl, rootDomain) {
  const $ = cheerio.load(String(html || ""));
  const raw = String(html || "");
  const text = $.root().text().replace(/\s+/g, " ");
  const found = { emails: [], phones: [], names: [], fqdns: [] };
  const add = (key, value, confidence = "Observed") => { if (!value) return; const clean = String(value).trim(); if (!clean) return; if (!found[key].some(x => x.value === clean && x.sourceUrl === sourceUrl)) found[key].push({ value: clean, sourceUrl, confidence }); };
  $("a[href^='mailto:']").each((_, el) => add("emails", ($(el).attr("href") || "").replace(/^mailto:/i, "").split("?")[0].toLowerCase()));
  $("a[href^='tel:']").each((_, el) => add("phones", decodeURIComponent(($(el).attr("href") || "").replace(/^tel:/i, "")).trim()));
  for (const email of `${text} ${raw}`.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || []) add("emails", email.toLowerCase());
  for (const phone of `${text} ${raw}`.match(/(?:\+?\d[\d ()().-]{7,}\d)/g) || []) add("phones", phone.replace(/\s+/g, " "));
  const hostRe = /\b(?:https?:\/\/)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b/ig;
  for (const fqdn of text.match(hostRe) || []) { const value = fqdn.toLowerCase().replace(/^https?:\/\//, ""); if (value.endsWith(rootDomain) && value !== rootDomain) add("fqdns", value); }
  $("script[type='application/ld+json']").each((_, el) => { try { const raw = JSON.parse($(el).text()); const rows = Array.isArray(raw) ? raw : [raw]; rows.forEach(row => { if (row && typeof row === "object") { if (row.email) add("emails", String(row.email).replace(/^mailto:/i, "").toLowerCase()); if (row.telephone) add("phones", row.telephone); if (/Person/i.test(String(row["@type"] || "")) && row.name) add("names", row.name); } }); } catch {} });
  return found;
}

async function collectProfile(baseUrl, domain) {
  const res = await axios.get(baseUrl, { timeout: 12000, maxRedirects: 5, validateStatus: (s) => s < 500, headers: UA, responseType: "text", maxContentLength: 3e6 });
  const html = String(res.data), base = res.request?.res?.responseUrl || baseUrl;
  const abs = (h) => { if (!h) return null; try { const u = new URL(h, base); return /^https?:$/.test(u.protocol) ? u.href : null; } catch { return null; } };
  const dec = (s) => String(s).replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#0?39;/g, "'");
  const meta = (k) => { const m = html.match(new RegExp(`<meta[^>]+(?:property|name)=["']${k}["'][^>]*content=["']([^"']*)["']`, "i")) || html.match(new RegExp(`<meta[^>]+content=["']([^"']*)["'][^>]*(?:property|name)=["']${k}["']`, "i")); return m ? dec(m[1]) : null; };
  const link = (re) => [...html.matchAll(/<link\b[^>]*>/gi)].map((m) => m[0]).filter((t) => re.test(t)).map((t) => abs((t.match(/href=["']([^"']+)["']/i) || [])[1] || "")).filter(Boolean);
  const hrefs = [...html.matchAll(/href=["']([^"'#]+)["']/gi)].map((m) => m[1]);

  const ld = [];
  for (const m of html.matchAll(/<script[^>]+application\/ld\+json[^>]*>([\s\S]*?)<\/script>/gi)) {
    try { const j = JSON.parse(m[1]); ld.push(...(Array.isArray(j) ? j : j["@graph"] || [j])); } catch {}
  }
  const types = (o) => [].concat(o["@type"] || []);
  const org = ld.find((o) => types(o).some((t) => /Organization|LocalBusiness|Corporation|Store|NGO/.test(t))) || {};
  const addr = org.address && typeof org.address === "object" ? Object.entries(org.address).filter(([k, v]) => !k.startsWith("@") && typeof v === "string" && !v.startsWith("http")).map(([, v]) => v).join(", ") : org.address || null;

  const same = new Set(), pages = {}, pdfs = new Set(), host = domain.replace(/^www\./, "");
  const social = new Map();
  const addSocial = (raw, via) => {
    const u = (() => { try { return new URL(abs(raw) || ""); } catch { return null; } })(); if (!u) return;
    const pl = platformOf(u); if (!pl) return;
    const url = u.origin + u.pathname.replace(/\/$/, "");
    if (!social.has(url)) social.set(url, { platform: pl, url, onSite: true, via });
  };
  hrefs.forEach((h) => addSocial(h, "site link"));
  [].concat(org.sameAs || []).forEach((h) => addSocial(h, "structured data (sameAs)"));
  const emails = new Set(), phones = new Set();
  for (const h of hrefs) {
    if (/^mailto:/i.test(h)) emails.add(h.slice(7).split("?")[0].toLowerCase());
    else if (/^tel:/i.test(h)) phones.add(decodeURIComponent(h.slice(4)).trim());
    const a = abs(h); if (!a) continue;
    const u = new URL(a);
    if (/\.pdf$/i.test(u.pathname) && pdfs.size < 20) pdfs.add(a);
    if (u.hostname.replace(/^www\./, "").endsWith(host)) {
      const t = Object.keys(PAGE).find((k) => PAGE[k].test(u.pathname));
      if (t) { pages[t] = pages[t] || []; if (!pages[t].includes(a) && pages[t].length < 3) pages[t].push(a); }
    }
  }
  const crawlUrls = new Set([base, ...CRAWL_PATHS.map(p => new URL(p, base).href)]);
  const sitemapLinks = hrefs.filter(h => /sitemap/i.test(h)).map(abs).filter(Boolean);
  for (const url of sitemapLinks.slice(0, 2)) { try { const xml = String((await axios.get(url, { timeout: 8000, headers: UA, maxContentLength: 2e6 })).data); for (const match of xml.matchAll(/<loc>\s*([^<]+)\s*<\/loc>/gi)) crawlUrls.add(abs(match[1])); } catch {} }
  for (const url of Object.values(pages).flat()) crawlUrls.add(url);
  const contactPages = [...crawlUrls].filter(url => { try { const u = new URL(url); return u.hostname.replace(/^www\./, "") === host; } catch { return false; } }).slice(0, 20);
  const contactResults = await pool(contactPages, 5, async (url) => { try { const r = await axios.get(url, { timeout: 9000, maxRedirects: 3, validateStatus: s => s < 400, headers: UA, responseType: "text", maxContentLength: 2e6 }); return { url, ...extractPublicContacts(r.data, url, host) }; } catch { return { url, emails: [], phones: [], names: [], fqdns: [] }; } });
  const contacts = { emails: [], phones: [], names: [], fqdns: [] };
  for (const row of contactResults) for (const key of Object.keys(contacts)) for (const item of row[key]) { if (!contacts[key].some(x => x.value === item.value && x.sourceUrl === item.sourceUrl)) contacts[key].push(item); if (key === "emails") emails.add(item.value); if (key === "phones") phones.add(item.value); }
  const brand = host.split(".")[0];
  const list = await pool([...social.values()].slice(0, 12), 5, (p) => verify(p, host));
  if (!list.some((p) => p.platform === "github")) { try { const g = await githubGuess(brand, host); if (g) list.push(g); } catch {} }
  const rank = { "Officially linked": 0, "Strong match": 1, Unverified: 2 };
  list.sort((a, b) => rank[a.confidence] - rank[b.confidence]);

  let manifest = null;
  const mUrl = link(/rel=["']manifest["']/i)[0];
  if (mUrl) { try { const m = (await axios.get(mUrl, { timeout: 6000, headers: UA })).data; manifest = { url: mUrl, name: m.name || null, shortName: m.short_name || null, themeColor: m.theme_color || null }; } catch {} }

  return {
    source: base, fetchedAt: new Date().toISOString(),
    company: {
      name: org.name || meta("og:site_name") || ((html.match(/<title[^>]*>([^<]*)/i) || [])[1] || "").trim() || null,
      description: org.description || meta("og:description") || meta("description"),
      tagline: org.slogan || null, logo: abs((typeof org.logo === "object" ? org.logo?.url : org.logo) || "") || null,
      foundingDate: org.foundingDate || null, address: addr, emails: [...emails], phones: [...phones],
    },
    social: list, pages, contacts, crawledPages: contactPages,
    metadata: {
      canonical: link(/rel=["']canonical["']/i)[0] || null, lang: (html.match(/<html[^>]+lang=["']([^"']+)/i) || [])[1] || null,
      favicon: link(/rel=["'][^"']*icon[^"']*["']/i)[0] || null, ogTitle: meta("og:title"), ogImage: abs(meta("og:image") || ""),
      schemaTypes: [...new Set(ld.flatMap(types))].slice(0, 15), feeds: link(/type=["']application\/(rss|atom)\+xml["']/i), manifest, pdfs: [...pdfs], images: (html.match(/<img\b/gi) || []).length, imagesNoAlt: [...html.matchAll(/<img\b[^>]*>/gi)].filter((m) => !/\balt=["'][^"']+/i.test(m[0])).length,
    },
  };
}
module.exports = { collectProfile, platformOf, extractPublicContacts };
