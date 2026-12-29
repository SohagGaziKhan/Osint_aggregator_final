const NOTE = "Compiled only from publicly available sources. Findings marked unverified or of low/medium confidence must be validated before action. Use only on domains you own or are authorised to assess.";

const BR = require("./brand");
async function toDocx(m) {
  const D = require("docx");
  const { Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, WidthType, ShadingType, HeadingLevel, AlignmentType, Footer, Header, ImageRun, PageNumber, LevelFormat, PageBreak } = D;
  const { ImageWatermark, TextWatermark } = require("docx/watermarks");
  const graphImage = require("./graphImage");
  const brand = BR.name(), lg = BR.logo();
  const watermark = lg
    ? new ImageWatermark({ type: lg.type, data: lg.buf, transformation: { width: Math.round(300 * lg.w / Math.max(lg.w, lg.h)), height: Math.round(300 * lg.h / Math.max(lg.w, lg.h)) }, washout: true, title: `${brand} watermark` })
    : new TextWatermark({ text: brand.toUpperCase(), color: "AAB4C2", opacity: 0.12, bold: true });
  const K = 2600, V = 6426; // A4 with 1" margins = 9026 DXA
  const cell = (t, w, fill, bold) => new TableCell({ width: { size: w, type: WidthType.DXA }, shading: fill ? { type: ShadingType.CLEAR, fill } : undefined, margins: { top: 60, bottom: 60, left: 100, right: 100 }, children: [new Paragraph({ children: [new TextRun({ text: String(t), bold, size: 19 })] })] });
  const run = (text, o = {}) => new Paragraph({ spacing: o.spacing, children: [new TextRun({ text, ...o.run })] });
  const body = [run(m.title, { spacing: { before: 2400 }, run: { bold: true, size: 48, color: "1F3A5F" } }), run(m.domain, { run: { size: 36 } }), run(`Generated: ${m.generatedAt}`, { run: { size: 22, color: "666666" } }), run(`Overall risk: ${m.risk || "n/a"}`, { run: { size: 26, bold: true } }), run(NOTE, { spacing: { before: 600 }, run: { italics: true, size: 20 } }), new Paragraph({ children: [new PageBreak()] })];
  body.push(new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun("Contents")] }));
  for (const s of m.sections) body.push(run(s.title, { run: { size: 22 } }));
  for (const s of m.sections) {
    body.push(new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun(s.title)] }));
    if (s.source) body.push(run(`Source: ${s.source}`, { run: { italics: true, size: 18, color: "666666" } }));
    if (s.title.includes("Entity Relationship") && m.graph && m.graph.nodes.length) {
      const svg = Buffer.from(graphImage.svg(m.graph));
      body.push(new Paragraph({ alignment: AlignmentType.CENTER, children: [new ImageRun({
        type: "svg",
        data: svg,
        fallback: { type: "png", data: graphImage.png(m.graph) },
        transformation: { width: 450, height: 280 },
        altText: { title: "Relationship graph", description: "Observed entities and their relationships", name: "Relationship graph" },
      })] }));
    }
    if (s.rows.length) body.push(new Table({ width: { size: K + V, type: WidthType.DXA }, columnWidths: [K, V], rows: s.rows.map(([k, v]) => new TableRow({ children: [cell(k, K, "EEF2F7", true), cell(v, V)] })) }));
    const SEVC = { HIGH: "C62828", MEDIUM: "D9822B", LOW: "3F72AF" };
    for (const b of s.bullets) { const m = /^\[(HIGH|MEDIUM|LOW)\]\s*/.exec(b); body.push(new Paragraph({ numbering: { reference: "b", level: 0 }, children: m ? [new TextRun({ text: m[0], bold: true, size: 19, color: SEVC[m[1]] }), new TextRun({ text: b.slice(m[0].length), size: 19 })] : [new TextRun({ text: b, size: 19 })] })); }
  }
  const doc = new Document({
    numbering: { config: [{ reference: "b", levels: [{ level: 0, format: LevelFormat.BULLET, text: "•", alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 270 } } } }] }] },
    styles: { default: { document: { run: { font: "Calibri", size: 21 } } }, paragraphStyles: [{ id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true, run: { size: 30, bold: true, color: "1F3A5F" }, paragraph: { spacing: { before: 320, after: 120 }, outlineLevel: 0 } }] },
    sections: [{ properties: { page: { size: { width: 11906, height: 16838 }, margin: { top: 1440, bottom: 1440, left: 1440, right: 1440 } } },
      headers: { default: new Header({ children: [
        new Paragraph({ children: [watermark] }),
        new Paragraph({ children: [...(lg ? [new ImageRun({ type: lg.type, data: lg.buf, transformation: { width: Math.round(40 * lg.w / lg.h), height: 40 } }), new TextRun({ text: "  ", size: 16 })] : []), new TextRun({ text: brand, bold: true, size: 20, color: "1F3A5F" })] }),
      ] }) },
      footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: `${brand} - ${BR.tagline()} - Report · Page `, size: 16 }), new TextRun({ children: [PageNumber.CURRENT], size: 16 })] })] }) }, children: body }],
  });
  return Packer.toBuffer(doc);
}

async function toPdf(m) {
  const { PDFDocument, StandardFonts, rgb } = require("pdf-lib");
  const brand = BR.name(), lg = BR.logo();
  const pdf = await PDFDocument.create(), f = await pdf.embedFont(StandardFonts.Helvetica), b = await pdf.embedFont(StandardFonts.HelveticaBold);
  const W = 595, H = 842, M = 50; let page, y;
  const np = () => { page = pdf.addPage([W, H]); y = H - M; }; np();
  const clean = (s) => String(s).replace(/[^\x20-\x7E\xA0-\xFF]/g, "?"); // standard PDF fonts: Latin-1 only (use the Word file for other scripts)
  const wrap = (t, font, size, w) => {
    const out = [];
    for (const para of clean(t).split("\n")) {
      let line = "";
      for (let word of para.split(" ")) {
        while (font.widthOfTextAtSize(word, size) > w) { let k = word.length - 1; while (k > 1 && font.widthOfTextAtSize(word.slice(0, k), size) > w) k--; if (line) { out.push(line); line = ""; } out.push(word.slice(0, k)); word = word.slice(k); }
        const t2 = line ? line + " " + word : word;
        if (font.widthOfTextAtSize(t2, size) > w && line) { out.push(line); line = word; } else line = t2;
      }
      out.push(line);
    }
    return out;
  };
  const write = (t, { font = f, size = 9.5, color = rgb(0.1, 0.1, 0.1), indent = 0, gap = 3 } = {}) => { for (const l of wrap(t, font, size, W - 2 * M - indent)) { if (y < M + size) np(); page.drawText(l, { x: M + indent, y, size, font, color }); y -= size + gap; } };
  const drawTable = (rows) => {
    const tableW = W - 2 * M, keyW = 150, lineH = 10, pad = 4;
    const header = () => {
      if (y < M + 24) np();
      const h = 20, bottom = y - h;
      page.drawRectangle({ x: M, y: bottom, width: tableW, height: h, color: rgb(0.12, 0.23, 0.37) });
      page.drawText("Field", { x: M + pad, y: bottom + 6, size: 8, font: b, color: rgb(1, 1, 1) });
      page.drawText("Value", { x: M + keyW + pad, y: bottom + 6, size: 8, font: b, color: rgb(1, 1, 1) });
      page.drawLine({ start: { x: M + keyW, y: bottom }, end: { x: M + keyW, y }, thickness: 0.5, color: rgb(0.78, 0.82, 0.87) });
      y = bottom;
    };
    header();
    rows.forEach(([key, value], ri) => {
      const a = wrap(key, f, 8, keyW - 2 * pad), c = wrap(value, f, 8, tableW - keyW - 2 * pad), lines = Math.max(a.length, c.length);
      let offset = 0;
      while (offset < lines) {
        const capacity = Math.floor((y - M - 2 * pad) / lineH);
        if (capacity < 1) { np(); header(); continue; }
        const count = Math.min(capacity, lines - offset), h = count * lineH + 2 * pad, bottom = y - h;
        page.drawRectangle({ x: M, y: bottom, width: tableW, height: h, color: ri % 2 ? rgb(0.96, 0.97, 0.98) : rgb(1, 1, 1) });
        page.drawLine({ start: { x: M, y: bottom }, end: { x: M + tableW, y: bottom }, thickness: 0.4, color: rgb(0.82, 0.85, 0.89) });
        page.drawLine({ start: { x: M + keyW, y: bottom }, end: { x: M + keyW, y: y }, thickness: 0.4, color: rgb(0.82, 0.85, 0.89) });
        for (let i = 0; i < count; i++) {
          if (a[offset + i]) page.drawText(a[offset + i], { x: M + pad, y: y - pad - 8 - i * lineH, size: 8, font: b, color: rgb(0.15, 0.2, 0.27) });
          if (c[offset + i]) page.drawText(c[offset + i], { x: M + keyW + pad, y: y - pad - 8 - i * lineH, size: 8, font: f, color: rgb(0.1, 0.1, 0.1) });
        }
        y = bottom;
        offset += count;
        if (offset < lines) { np(); header(); }
      }
    });
    y -= 3;
  };
  y -= 150; write(m.title, { font: b, size: 24, color: rgb(0.12, 0.23, 0.37), gap: 8 }); write(m.domain, { size: 16, gap: 8 }); write(`Investigation ID: ${m.investigationId || "n/a"}`, { size: 11 });
  write(`Generated: ${m.generatedAt}`, { size: 11 }); write(`Overall risk: ${m.risk || "n/a"}`, { font: b, size: 13, gap: 14 }); write(NOTE, { size: 10 }); write(BR.tagline(), { font: b, size: 12, color: rgb(0.12, 0.23, 0.37) }); np();
  const starts = [];
  for (const s of m.sections) {
    if (y < M + 80) np();
    y -= 8; write(s.title, { font: b, size: 14, color: rgb(0.12, 0.23, 0.37), gap: 5 }); starts.push([s.title, pdf.getPageCount()]);
    if (s.source) write(`Source: ${s.source}`, { size: 8, color: rgb(0.4, 0.4, 0.4) });
    if (s.rows.length) drawTable(s.rows);
    const SEV = { HIGH: rgb(0.78, 0.16, 0.16), MEDIUM: rgb(0.85, 0.5, 0.17), LOW: rgb(0.25, 0.45, 0.69) };
    for (const x of s.bullets) { const m = /^\[(HIGH|MEDIUM|LOW)\]/.exec(x); if (m) { if (y < M + 24) np(); page.drawRectangle({ x: M + 2, y: y - 1, width: 4, height: 9, color: SEV[m[1]] }); } write(`- ${x}`, { indent: 12, size: 9 }); }
  }
  const g = m.graph;
  if (g && g.nodes.length) {
    np(); write("Relationship Graph (every edge comes from a collected observation)", { font: b, size: 13, color: rgb(0.12, 0.23, 0.37), gap: 6 }); starts.push(["Relationship Graph (figure)", pdf.getPageCount()]);
    const types = [...new Set(g.nodes.map((n) => n.type))].filter((t) => t !== "domain"), pos = {}, cx = W / 2, cy = H / 2 - 20, sc = Math.min(1, 235 / (95 + Math.max(0, types.length - 1) * 45));
    g.nodes.filter((n) => n.type === "domain").forEach((n) => { pos[n.id] = [cx, cy]; });
    types.forEach((t, ti) => { const l = g.nodes.filter((n) => n.type === t), r = (95 + ti * 45) * sc; l.forEach((n, i) => { const a = 2 * Math.PI * i / l.length + ti; pos[n.id] = [cx + Math.cos(a) * r, cy + Math.sin(a) * r]; }); });
    g.edges.forEach((e) => { if (pos[e.from] && pos[e.to]) page.drawLine({ start: { x: pos[e.from][0], y: pos[e.from][1] }, end: { x: pos[e.to][0], y: pos[e.to][1] }, thickness: 0.4, color: rgb(0.65, 0.65, 0.7) }); });
    const pal = [rgb(0.17, 0.42, 0.69), rgb(0.18, 0.5, 0.35), rgb(0.72, 0.47, 0.12), rgb(0.61, 0.17, 0.17), rgb(0.42, 0.27, 0.76), rgb(0.17, 0.48, 0.48), rgb(0.59, 0.35, 0.09)];
    g.nodes.forEach((n) => { const p = pos[n.id]; if (!p) return; page.drawCircle({ x: p[0], y: p[1], size: n.type === "domain" ? 7 : 4, color: n.type === "domain" ? rgb(0.12, 0.37, 0.84) : pal[types.indexOf(n.type) % pal.length] });
      page.drawText(clean(n.id.length > 24 ? n.id.slice(0, 23) + "~" : n.id), { x: p[0] - 3 * Math.min(n.id.length, 24) * 0.55, y: p[1] + 7, size: 5.5, font: f, color: rgb(0.15, 0.15, 0.15) }); });
    types.forEach((t, i) => { page.drawCircle({ x: M + 4, y: M + 8 + i * 11, size: 3.5, color: pal[i % pal.length] }); page.drawText(clean(t), { x: M + 12, y: M + 5 + i * 11, size: 7, font: f, color: rgb(0.3, 0.3, 0.3) }); });
  }
  { const tp = pdf.insertPage(1, [W, H]); let ty = H - M - 30; tp.drawText("Table of Contents", { x: M, y: ty, size: 16, font: b, color: rgb(0.12, 0.23, 0.37) }); ty -= 28;
    for (const [t, pg] of starts) { if (ty < M) break; const num = String(pg + 1); tp.drawText(clean(t), { x: M, y: ty, size: 10, font: f, color: rgb(0.1, 0.1, 0.1) }); tp.drawText(num, { x: W - M - f.widthOfTextAtSize(num, 10), y: ty, size: 10, font: f, color: rgb(0.1, 0.1, 0.1) }); ty -= 16; } }
  if (lg) { const img = lg.type === "png" ? await pdf.embedPng(lg.buf) : await pdf.embedJpg(lg.buf), hw = 26 * lg.w / lg.h, ww = 300, wh = ww * lg.h / lg.w;
    pdf.getPages().forEach((p) => { p.drawImage(img, { x: (W - ww) / 2, y: (H - wh) / 2, width: ww, height: wh, opacity: 0.06 }); p.drawImage(img, { x: M, y: H - 38, width: hw, height: 26 }); }); }
  pdf.getPages().forEach((p) => p.drawText(clean(brand), { x: lg ? M + 26 * lg.w / lg.h + 8 : M, y: H - 30, size: 10, font: b, color: rgb(0.12, 0.23, 0.37) }));
  pdf.getPages().forEach((p) => { const tg = clean(BR.tagline()); p.drawText(tg, { x: W / 2 - f.widthOfTextAtSize(tg, 7) / 2, y: 14, size: 7, font: f, color: rgb(0.5, 0.5, 0.5) }); });
  pdf.getPages().forEach((p, i, a) => p.drawText(`${clean(brand)} Report - ${i + 1}/${a.length}`, { x: W / 2 - 60, y: 25, size: 8, font: f, color: rgb(0.5, 0.5, 0.5) }));
  return Buffer.from(await pdf.save());
}
module.exports = { toDocx, toPdf };
