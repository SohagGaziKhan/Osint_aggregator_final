const zlib = require("zlib");

const COLORS = ["#2b6bb0", "#2e8059", "#b8771e", "#9c2b2b", "#6b45c2", "#2c7b7b", "#965a17"];
const escape = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" })[c]);

function layout(graph, width, height) {
  const nodes = (graph.nodes || []).slice(0, 100), ids = new Set(nodes.map((n) => n.id)), cx = width / 2, cy = height / 2;
  const types = [...new Set(nodes.map((n) => n.type))].filter((t) => t !== "domain"), pos = new Map();
  nodes.filter((n) => n.type === "domain").forEach((n) => pos.set(n.id, [cx, cy]));
  types.forEach((type, ti) => {
    const group = nodes.filter((n) => n.type === type), radius = Math.min(width, height) * (0.25 + 0.045 * ti);
    group.forEach((n, i) => {
      const angle = 2 * Math.PI * i / group.length + ti;
      pos.set(n.id, [cx + Math.cos(angle) * radius, cy + Math.sin(angle) * radius]);
    });
  });
  return { nodes, ids, types, pos, edges: (graph.edges || []).filter((e) => ids.has(e.from) && ids.has(e.to)).slice(0, 250) };
}

function svg(graph, width = 900, height = 560) {
  const g = layout(graph || {}, width, height), colors = new Map(g.types.map((t, i) => [t, COLORS[i % COLORS.length]]));
  const edges = g.edges.map((e) => {
    const a = g.pos.get(e.from), b = g.pos.get(e.to);
    return `<g><line x1="${a[0]}" y1="${a[1]}" x2="${b[0]}" y2="${b[1]}" stroke="#aab4c2" stroke-width="1.5"/><title>${escape(e.label || e.source || "observed relationship")}</title></g>`;
  }).join("");
  const nodes = g.nodes.map((n) => {
    const [x, y] = g.pos.get(n.id), color = n.type === "domain" ? "#1f4d8f" : colors.get(n.type);
    return `<g><circle cx="${x}" cy="${y}" r="${n.type === "domain" ? 11 : 8}" fill="${color}"/><text x="${x + 12}" y="${y + 4}" font-family="Arial,sans-serif" font-size="12" fill="#263445">${escape(n.id)}</text><title>${escape(n.type)}</title></g>`;
  }).join("");
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}"><rect width="100%" height="100%" fill="#ffffff"/>${edges}${nodes}</svg>`;
}

function png(graph, width = 900, height = 560) {
  const g = layout(graph || {}, width, height), pixels = Buffer.alloc(width * height * 4, 255);
  const rgb = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
  const dot = (x, y, color, radius = 1) => {
    const [r, gg, b] = rgb(color);
    for (let dy = -radius; dy <= radius; dy++) for (let dx = -radius; dx <= radius; dx++) {
      if (dx * dx + dy * dy > radius * radius) continue;
      const px = Math.round(x + dx), py = Math.round(y + dy);
      if (px < 0 || px >= width || py < 0 || py >= height) continue;
      const at = (py * width + px) * 4;
      pixels[at] = r; pixels[at + 1] = gg; pixels[at + 2] = b; pixels[at + 3] = 255;
    }
  };
  const line = (x0, y0, x1, y1) => {
    x0 = Math.round(x0); y0 = Math.round(y0); x1 = Math.round(x1); y1 = Math.round(y1);
    const dx = Math.abs(x1 - x0), sx = x0 < x1 ? 1 : -1, dy = -Math.abs(y1 - y0), sy = y0 < y1 ? 1 : -1;
    let error = dx + dy;
    while (true) {
      dot(x0, y0, "#aab4c2", 1);
      if (x0 === x1 && y0 === y1) break;
      const e2 = 2 * error;
      if (e2 >= dy) { error += dy; x0 += sx; }
      if (e2 <= dx) { error += dx; y0 += sy; }
    }
  };
  g.edges.forEach((e) => { const a = g.pos.get(e.from), b = g.pos.get(e.to); line(...a, ...b); });
  g.nodes.forEach((n) => {
    const [x, y] = g.pos.get(n.id), color = n.type === "domain" ? "#1f4d8f" : COLORS[g.types.indexOf(n.type) % COLORS.length];
    dot(x, y, color, n.type === "domain" ? 11 : 8);
  });

  const scanlines = Buffer.alloc((width * 4 + 1) * height);
  for (let y = 0; y < height; y++) pixels.copy(scanlines, y * (width * 4 + 1) + 1, y * width * 4, (y + 1) * width * 4);
  const crcTable = Array.from({ length: 256 }, (_, n) => {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
  });
  const crc = (data) => {
    let c = 0xffffffff;
    for (const byte of data) c = crcTable[(c ^ byte) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type, data) => {
    const name = Buffer.from(type), len = Buffer.alloc(4), sum = Buffer.alloc(4);
    len.writeUInt32BE(data.length); sum.writeUInt32BE(crc(Buffer.concat([name, data])));
    return Buffer.concat([len, name, data, sum]);
  };
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width, 0); header.writeUInt32BE(height, 4); header[8] = 8; header[9] = 6;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", header), chunk("IDAT", zlib.deflateSync(scanlines)), chunk("IEND", Buffer.alloc(0))]);
}

module.exports = { svg, png };
