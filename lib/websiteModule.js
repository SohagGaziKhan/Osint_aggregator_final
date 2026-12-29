const axios = require("axios");
const cheerio = require("cheerio");

const SOCIAL_PATTERNS = {
  Facebook: /facebook\.com\/[^\s"'>]+/i,
  LinkedIn: /linkedin\.com\/(company|in)\/[^\s"'>]+/i,
  Twitter_X: /(twitter\.com|x\.com)\/[^\s"'>]+/i,
  Instagram: /instagram\.com\/[^\s"'>]+/i,
  YouTube: /youtube\.com\/(channel|c|user|@)[^\s"'>]+/i,
  GitHub: /github\.com\/[^\s"'>]+/i,
  Medium: /medium\.com\/[^\s"'>]+/i,
};

const TECH_SIGNATURES = [
  { name: "WordPress", test: (html) => /(?:wp-content|wp-includes|<meta[^>]+generator=["'][^"']*wordpress)/i.test(html) },
  { name: "Next.js", test: (html) => /__NEXT_DATA__|(?:src|href)=["'][^"']*\/_next\//i.test(html) },
  { name: "React", test: (html) => /data-reactroot|react-dom(?:\.production)?\.min\.js|__REACT_DEVTOOLS_GLOBAL_HOOK__/i.test(html) },
  { name: "Vue.js", test: (html) => /data-v-[a-z0-9]{6,}|(?:src|href)=["'][^"']*vue(?:\.runtime)?(?:\.min)?\.js/i.test(html) },
  { name: "Angular", test: (html) => /\bng-version=["']|\bng-app=["']|zone\.js/i.test(html) },
  { name: "Laravel", test: (html, headers) => /laravel_session/i.test(JSON.stringify(headers)) },
  { name: "Shopify", test: (html) => /cdn\.shopify\.com/i.test(html) },
  { name: "Cloudflare", test: (html, headers) => /cloudflare/i.test(JSON.stringify(headers)) },
];

function extractWebsiteSignals(html, headers = {}) {
  const $ = cheerio.load(String(html || ""));
  const socialLinks = {};
  $("a[href]").each((i, el) => {
    const href = $(el).attr("href") || "";
    for (const [platform, pattern] of Object.entries(SOCIAL_PATTERNS)) {
      if (pattern.test(href) && !socialLinks[platform]) socialLinks[platform] = href.match(pattern)[0];
    }
  });

  const emailSet = new Set();
  $('a[href^="mailto:"]').each((i, el) => {
    const email = ($(el).attr("href") || "").replace(/^mailto:/i, "").split("?")[0].trim();
    if (email) emailSet.add(email.toLowerCase());
  });
  (String(html || "").match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || []).forEach((e) => emailSet.add(e.toLowerCase()));
  const emails = [...emailSet].filter((e) => !/\.(png|jpe?g|gif|svg|webp|css|js|woff2?)$/i.test(e) && !/@\d+x\./.test(e));

  const techEvidence = [];
  for (const sig of TECH_SIGNATURES) {
    if (sig.test(String(html || ""), headers)) {
      const evidence = sig.name === "Cloudflare" && headers.server ? `server header: ${headers.server}` : `public HTML/headers matched ${sig.name} fingerprint`;
      techEvidence.push({ name: sig.name, evidence });
    }
  }
  if (headers["x-powered-by"]) techEvidence.push({ name: `X-Powered-By: ${headers["x-powered-by"]}`, evidence: "x-powered-by response header" });
  if (headers.server) techEvidence.push({ name: `Server: ${headers.server}`, evidence: "server response header" });

  const jsonLdTypes = new Set();
  $('script[type="application/ld+json"]').each((i, el) => {
    try {
      const value = JSON.parse($(el).text());
      const rows = Array.isArray(value) ? value : [value];
      rows.forEach((row) => {
        if (row && typeof row === "object") {
          if (Array.isArray(row["@graph"])) row["@graph"].forEach((x) => x && x["@type"] && jsonLdTypes.add(String(x["@type"])));
          else if (row["@type"]) (Array.isArray(row["@type"]) ? row["@type"] : [row["@type"]]).forEach((x) => jsonLdTypes.add(String(x)));
        }
      });
    } catch { /* malformed JSON-LD is ignored, never invented */ }
  });

  return {
    socialLinks,
    emails,
    techStack: techEvidence.map((x) => x.name),
    techEvidence,
    title: $("title").first().text().trim() || null,
    metaDescription: $('meta[name="description"]').attr("content") || null,
    canonical: $('link[rel="canonical"]').attr("href") || null,
    language: $("html").attr("lang") || null,
    headings: $("h1, h2, h3").slice(0, 20).map((i, el) => $(el).text().replace(/\s+/g, " ").trim()).get().filter(Boolean),
    jsonLdTypes: [...jsonLdTypes].slice(0, 30),
    favicon: $('link[rel~="icon"]').first().attr("href") || $('link[rel="shortcut icon"]').first().attr("href") || null,
  };
}

/**
 * Fetches the homepage of a domain and extracts social links, public emails,
 * and basic tech-stack hints from the publicly served HTML/headers.
 * @param {string} url - full URL e.g. https://example.com
 */
async function analyzeWebsite(url) {
  const result = {
    socialLinks: {},
    emails: [],
    techStack: [],
    title: null,
    metaDescription: null,
    canonical: null,
    language: null,
    headings: [],
    jsonLdTypes: [],
    favicon: null,
    techEvidence: [],
    httpStatus: null,
    finalUrl: url,
    error: null,
  };

  try {
    const res = await axios.get(url, {
      timeout: 10000,
      headers: { "User-Agent": "Mozilla/5.0 (compatible; OSINTAggregatorBot/1.0)" },
      maxRedirects: 5,
      validateStatus: () => true,
    });
    const signals = extractWebsiteSignals(res.data, res.headers);
    Object.assign(result, signals);
    result.httpStatus = res.status;
    result.finalUrl = res.request?.res?.responseUrl || res.config?.url || url;
    if (res.status >= 400) result.error = `HTTP ${res.status}`;
  } catch (err) {
    result.error = err.message;
  }

  return result;
}

/**
 * Fetches robots.txt and extracts Disallow/Allow/Sitemap directives.
 * @param {string} baseUrl - e.g. https://example.com
 */
async function fetchRobotsTxt(baseUrl) {
  try {
    const res = await axios.get(`${baseUrl}/robots.txt`, { timeout: 8000 });
    const lines = res.data.split("\n").map((l) => l.trim()).filter(Boolean);
    return { found: true, lines: lines.slice(0, 100) };
  } catch (err) {
    return { found: false, lines: [], ...(err.response ? {} : { unavailable: true, error: err.message }) };
  }
}

/**
 * Fetches sitemap.xml (if present) and extracts <loc> URLs (capped).
 * @param {string} baseUrl
 */
async function fetchSitemap(baseUrl) {
  try {
    const res = await axios.get(`${baseUrl}/sitemap.xml`, { timeout: 8000 });
    const $ = cheerio.load(res.data, { xmlMode: true });
    const urls = [];
    $("loc").each((i, el) => {
      if (urls.length < 50) urls.push($(el).text());
    });
    return { found: true, urls };
  } catch (err) {
    return { found: false, urls: [], ...(err.response ? {} : { unavailable: true, error: err.message }) };
  }
}

module.exports = { analyzeWebsite, extractWebsiteSignals, fetchRobotsTxt, fetchSitemap };
