// Outbound-connection guard (SSRF / DNS rebinding / redirect). Applied to axios defaults and the raw TLS probe.
//  - lookup(): every connection re-resolves the hostname and refuses private/internal results (so a name that changes its answer after the first check is still blocked)
//  - beforeRedirect(): a redirect to an IP literal (or an unparsable host) that is private/internal is aborted, because IP literals skip DNS lookup
const dns = require("dns"), net = require("net"), http = require("http"), https = require("https");
const priv = (ip) => require("./recon").isPrivateIp(ip);
function lookup(host, opts, cb) {
  if (typeof opts === "function") { cb = opts; opts = {}; }
  dns.lookup(host, opts, (err, addr, fam) => {
    if (err) return cb(err);
    const list = Array.isArray(addr) ? addr.map((a) => a.address) : [addr];
    if (!list.length || list.some(priv)) { const e = new Error("Blocked: " + host + " resolves to a private or internal address"); e.code = "EBLOCKED"; return cb(e); }
    cb(null, addr, fam);
  });
}
function beforeRedirect(options) {
  const h = String(options.hostname || options.host || "").replace(/^\[|\]$/g, "");
  if (!h || (net.isIP(h) && priv(h))) { const e = new Error("Blocked redirect to " + (h || "an invalid host")); e.code = "EBLOCKED"; throw e; }
}
let done = false;
function install() {
  if (done) return; done = true; const axios = require("axios");
  axios.defaults.httpAgent = new http.Agent({ lookup }); axios.defaults.httpsAgent = new https.Agent({ lookup });
  axios.defaults.beforeRedirect = beforeRedirect; axios.defaults.maxRedirects = Math.min(axios.defaults.maxRedirects || 5, 5);
}
module.exports = { lookup, beforeRedirect, install };
