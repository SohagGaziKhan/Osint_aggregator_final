// Central brand config for exports. Logo comes ONLY from the file you configure (BRAND_LOGO_FILE); nothing is invented.
const fs = require("fs");
const name = () => process.env.BRAND_NAME || "SoftInza OSINT";
let cache;
function logo() {
  if (cache !== undefined) return cache;
  cache = null; const p = process.env.BRAND_LOGO_FILE; if (!p) return cache;
  try {
    const buf = fs.readFileSync(p); if (buf.length > 2 * 1024 * 1024) return cache;
    if (buf.slice(0, 4).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47]))) cache = { buf, type: "png", w: buf.readUInt32BE(16), h: buf.readUInt32BE(20) };
    else if (buf[0] === 0xff && buf[1] === 0xd8) { let i = 2; while (i < buf.length) { if (buf[i] !== 0xff) break; const m = buf[i + 1]; if (m >= 0xc0 && m <= 0xc3) { cache = { buf, type: "jpg", h: buf.readUInt16BE(i + 5), w: buf.readUInt16BE(i + 7) }; break; } i += 2 + buf.readUInt16BE(i + 2); } }
  } catch (e) { console.error("logo not loaded:", e.message); }
  return cache;
}
const tagline = () => process.env.BRAND_TAGLINE || "Everything Digital One Destination";
module.exports = { name, tagline, logo, _reset: () => { cache = undefined; } };
