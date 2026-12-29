/**
 * Builds categorised Google Dork queries for a domain. No automated searching or scraping:
 * it only creates query strings and links the user opens in their own browser.
 */
function generateDorks(domain) {
  const brand = domain.split(".")[0], d = domain;
  const q = (cat, label, query) => ({ cat, label, query });
  const dorks = [
    q("General", "All indexed pages", `site:${d}`),
    q("General", "Indexed subdomains (excluding www)", `site:*.${d} -www`),
    q("General", "Mentions on other sites", `"${d}" -site:${d}`),
    q("General", "Sitemap / robots pages", `site:${d} inurl:sitemap OR inurl:robots`),
    q("Documents", "PDF documents", `site:${d} filetype:pdf`),
    q("Documents", "Word documents", `site:${d} filetype:doc OR filetype:docx`),
    q("Documents", "Spreadsheets", `site:${d} filetype:xls OR filetype:xlsx OR filetype:csv`),
    q("Documents", "Presentations", `site:${d} filetype:ppt OR filetype:pptx`),
    q("Documents", "Text files", `site:${d} filetype:txt`),
    q("Admin & login", "Login / admin pages", `site:${d} inurl:login OR inurl:admin OR inurl:signin`),
    q("Admin & login", "WordPress admin", `site:${d} inurl:wp-admin OR inurl:wp-login`),
    q("Admin & login", "Dashboards / portals", `site:${d} inurl:dashboard OR inurl:portal`),
    q("Admin & login", "phpMyAdmin / DB tools", `site:${d} inurl:phpmyadmin OR inurl:adminer`),
    q("Exposure", "Config / env files", `site:${d} inurl:.env OR inurl:config`),
    q("Exposure", "Config file types", `site:${d} ext:xml OR ext:conf OR ext:cnf OR ext:ini`),
    q("Exposure", "Backup files", `site:${d} ext:bak OR ext:old OR ext:backup OR ext:zip`),
    q("Exposure", "SQL dumps", `site:${d} ext:sql`),
    q("Exposure", "Log files", `site:${d} ext:log`),
    q("Exposure", "Directory listings", `site:${d} intitle:"index of"`),
    q("Exposure", "Exposed .git folder", `site:${d} inurl:"/.git"`),
    q("Errors & debug", "PHP / SQL errors", `site:${d} intext:"sql syntax near" OR intext:"Warning: mysql"`),
    q("Errors & debug", "phpinfo pages", `site:${d} intitle:"phpinfo()"`),
    q("Cloud & code", "Amazon S3 mentions", `site:s3.amazonaws.com "${d}"`),
    q("Cloud & code", "Azure Blob mentions", `site:blob.core.windows.net "${d}"`),
    q("Cloud & code", "Google Cloud Storage mentions", `site:storage.googleapis.com "${d}"`),
    q("Cloud & code", "GitHub mentions", `site:github.com "${d}"`),
    q("Cloud & code", "GitLab mentions", `site:gitlab.com "${d}"`),
    q("Cloud & code", "Pastebin mentions", `site:pastebin.com "${d}"`),
    q("Cloud & code", "Trello boards", `site:trello.com "${d}"`),
    q("Cloud & code", "Public Google Docs", `site:docs.google.com "${d}"`),
    q("Brand", "LinkedIn company page", `site:linkedin.com/company "${d}"`),
    q("Brand", "Facebook page", `site:facebook.com "${brand}"`),
    q("Brand", "Careers / jobs", `site:${d} inurl:careers OR inurl:jobs`),
    q("Brand", "Press / news", `site:${d} inurl:press OR inurl:news`),
  ].map((x) => ({ ...x, url: `https://www.google.com/search?q=${encodeURIComponent(x.query)}` }));
  // Ratings/reviews: Google's real rating data needs the Places API (key + billing), so these are links only.
  dorks.push(
    { cat: "Reviews & ratings", label: "Google Maps listing & rating", query: brand, url: `https://www.google.com/maps/search/${encodeURIComponent(brand)}` },
    { cat: "Reviews & ratings", label: "Google reviews search", query: `${brand} reviews`, url: `https://www.google.com/search?q=${encodeURIComponent(brand + " reviews")}` },
    { cat: "Reviews & ratings", label: "Trustpilot page", query: d, url: `https://www.trustpilot.com/review/${encodeURIComponent(d)}` },
  );
  return dorks;
}
module.exports = { generateDorks };
