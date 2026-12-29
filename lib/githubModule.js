const axios = require("axios");
/** Public GitHub footprint of an officially linked profile (unauthenticated API: 60 req/hour). */
async function githubFootprint(login) {
  const get = (p) => axios.get(`https://api.github.com/${p}`, { timeout: 10000, headers: { "User-Agent": "OSINTAggregator" } }).then((r) => r.data);
  const [u, repos] = await Promise.all([get(`users/${encodeURIComponent(login)}`), get(`users/${encodeURIComponent(login)}/repos?per_page=100&sort=updated`)]);
  const langs = {}; repos.forEach((r) => { if (r.language) langs[r.language] = (langs[r.language] || 0) + 1; });
  return {
    login, url: u.html_url, type: u.type, name: u.name, blog: u.blog, publicRepos: u.public_repos, followers: u.followers, created: u.created_at,
    languages: Object.entries(langs).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([l]) => l),
    topRepos: repos.sort((a, b) => b.stargazers_count - a.stargazers_count).slice(0, 8).map((r) => ({ name: r.name, stars: r.stargazers_count, lang: r.language, updated: r.pushed_at })),
  };
}
module.exports = { githubFootprint };
