// Availability matrix for optional external tools (detected = binary found; "used" = enabled via EXTERNAL_TOOLS and wired into scans).
const { execFile } = require("child_process"), X = require("./externalTools");
const P = () => [["subfinder", "Subfinder", "subfinder", ["-version"], "MIT"], ["amass", "Amass", "amass", ["-version"], "Apache-2.0"], ["theharvester", "theHarvester", process.env.THEHARVESTER_CMD || "theHarvester", ["-h"], "GPL-2.0"],
  ["spiderfoot", "SpiderFoot", process.env.SPIDERFOOT_CMD || "spiderfoot", ["-V"], "MIT"], ["reconng", "Recon-ng", "recon-cli", ["-v"], "GPL-3.0"]];
const probe = ([id, label, bin, args, license]) => new Promise((resolve) => { const py = String(bin).endsWith(".py"); execFile(py ? "python3" : bin, py ? [bin, ...args] : args, { timeout: 8000, windowsHide: true }, (err, out, e2) => {
  const installed = !err || (err.code !== "ENOENT" && err.code !== "EACCES"), on = X.enabled().includes(id);
  resolve({ id, name: label, installed, version: installed ? String(out || e2 || "").split("\n")[0].slice(0, 80) : null, license, enabled: on, usedInScans: installed && on,
    note: !installed ? "Not installed on this server." : on ? "Used in scans (passive use only)." : "Detected. Add it to EXTERNAL_TOOLS to use it in scans." }); }); });
const SE = require("./softinzaEngine");
module.exports = { list: async () => [...(await Promise.all(P().map(probe))), { id: "softinza", name: "SoftInza Engine (built-in)", installed: true, version: null, license: "own code", enabled: SE.mode() !== "off", usedInScans: SE.mode() !== "off",
  note: { off: "Disabled (SOFTINZA_ENGINE=off).", auto: "Runs when no external tool produced a usable result.", always: "Runs on every scan." }[SE.mode()] }] };
