#!/usr/bin/env node
/**
 * Generates the static SVG diagrams used by the keytog concept guide.
 *
 * Run: node docs/diagrams/generate.mjs
 *
 * The SVGs are self-contained: palette, type, dark-mode rules, markers, and
 * patterns live inside each file so the diagrams render the same when opened
 * directly, embedded in an <img>, or printed.
 */

import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));

/* ------------------------------------------------------------------ */
/* Palette and shared SVG scaffolding                                  */
/* ------------------------------------------------------------------ */

const CSS = `
  :root {
    --ink: #1b1f24;
    --muted: #5c6470;
    --faint: #8b929c;
    --hair: #d6dae0;
    --surface: #ffffff;
    --plate: #fbfbf9;
    --town: #a16207;
    --town-soft: #f6ecd8;
    --castle: #0f766e;
    --castle-soft: #e3f2ef;
    --keep: #9f1239;
    --keep-soft: #f9e5ea;
    --slate: #475569;
    --slate-soft: #eef0f3;
    --key: #1d4ed8;
    --key-soft: #e8eefc;
    --ok: #166534;
    --no: #991b1b;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --ink: #e8eaed;
      --muted: #a5adb8;
      --faint: #7f8791;
      --hair: #343a43;
      --surface: #171a1e;
      --plate: #14171b;
      --town: #e0aa4b;
      --town-soft: #2a2113;
      --castle: #5eead4;
      --castle-soft: #102925;
      --keep: #fb7185;
      --keep-soft: #2c141a;
      --slate: #94a3b8;
      --slate-soft: #1b2028;
      --key: #93c5fd;
      --key-soft: #141f33;
      --ok: #86efac;
      --no: #fca5a5;
    }
  }
  @media print {
    :root {
      --ink: #1b1f24;
      --muted: #5c6470;
      --faint: #8b929c;
      --hair: #d6dae0;
      --surface: #ffffff;
      --plate: #ffffff;
      --town: #a16207;
      --town-soft: #f6ecd8;
      --castle: #0f766e;
      --castle-soft: #e3f2ef;
      --keep: #9f1239;
      --keep-soft: #f9e5ea;
      --slate: #475569;
      --slate-soft: #eef0f3;
      --key: #1d4ed8;
      --key-soft: #e8eefc;
      --ok: #166534;
      --no: #991b1b;
    }
  }
  text {
    font-family: "Avenir Next", "Segoe UI", ui-sans-serif, system-ui, -apple-system, sans-serif;
    fill: var(--ink);
  }
  .mono {
    font-family: ui-monospace, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace;
  }
  .label {
    font-size: 11px;
    letter-spacing: 0.14em;
    text-transform: uppercase;
    fill: var(--muted);
  }
  .title { font-size: 25px; font-weight: 650; letter-spacing: -0.02em; }
  .h { font-size: 17px; font-weight: 650; letter-spacing: -0.01em; }
  .body { font-size: 14px; }
  .small { font-size: 12px; fill: var(--muted); }
  .mono-sm { font-size: 11.5px; }
  .town { color: var(--town); }
  .castle { color: var(--castle); }
  .keep { color: var(--keep); }
  .slate { color: var(--slate); }
  .key { color: var(--key); }
  .muted { color: var(--muted); }
  .faint { color: var(--faint); }
  .hairline { stroke: var(--hair); }
  .dash { stroke-dasharray: 6 6; }
  .fine-dash { stroke-dasharray: 3 5; }
  .stroke { fill: none; stroke: currentColor; stroke-width: 1.6; stroke-linecap: round; stroke-linejoin: round; }
  .stroke-2 { fill: none; stroke: currentColor; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
  .wall { fill: none; stroke: currentColor; stroke-width: 5; stroke-linejoin: round; }
  .wall-inner { fill: none; stroke: currentColor; stroke-width: 1.25; stroke-linejoin: round; opacity: 0.55; }
`;

function defs() {
  return `
  <defs>
    <pattern id="townDots" width="16" height="16" patternUnits="userSpaceOnUse">
      <circle cx="4" cy="4" r="1.35" fill="var(--town)" opacity="0.28"/>
      <circle cx="12" cy="12" r="0.9" fill="var(--town)" opacity="0.16"/>
    </pattern>
    <pattern id="castleHatch" width="11" height="11" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
      <line x1="0" y1="0" x2="0" y2="11" stroke="var(--castle)" stroke-width="1.1" opacity="0.2"/>
    </pattern>
    <pattern id="keepCross" width="12" height="12" patternUnits="userSpaceOnUse">
      <line x1="0" y1="0" x2="12" y2="12" stroke="var(--keep)" stroke-width="1" opacity="0.2"/>
      <line x1="12" y1="0" x2="0" y2="12" stroke="var(--keep)" stroke-width="1" opacity="0.13"/>
    </pattern>
    <pattern id="cipherDots" width="17" height="17" patternUnits="userSpaceOnUse">
      <circle cx="3" cy="5" r="1.15" fill="var(--slate)" opacity="0.4"/>
      <circle cx="11" cy="2" r="0.8" fill="var(--slate)" opacity="0.28"/>
      <circle cx="14" cy="10" r="1" fill="var(--slate)" opacity="0.34"/>
      <circle cx="6" cy="13" r="0.7" fill="var(--slate)" opacity="0.26"/>
    </pattern>
    <marker id="arrowInk" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 0 L 10 5 L 0 10 z" fill="var(--ink)"/>
    </marker>
    <marker id="arrowMuted" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 0 L 10 5 L 0 10 z" fill="var(--muted)"/>
    </marker>
    <marker id="arrowTown" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 0 L 10 5 L 0 10 z" fill="var(--town)"/>
    </marker>
    <marker id="arrowCastle" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 0 L 10 5 L 0 10 z" fill="var(--castle)"/>
    </marker>
    <marker id="arrowKeep" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 0 L 10 5 L 0 10 z" fill="var(--keep)"/>
    </marker>
    <marker id="arrowSlate" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 0 L 10 5 L 0 10 z" fill="var(--slate)"/>
    </marker>
    <marker id="arrowKey" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 0 L 10 5 L 0 10 z" fill="var(--key)"/>
    </marker>
  </defs>`;
}

const MARKERS = {
  ink: "arrowInk",
  muted: "arrowMuted",
  town: "arrowTown",
  castle: "arrowCastle",
  keep: "arrowKeep",
  slate: "arrowSlate",
  key: "arrowKey",
};

const esc = (s) =>
  String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");

function svg({ width = 1100, height = 720, title, desc, body, extraDefs = "" }) {
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" role="img" aria-labelledby="title desc">
<title id="title">${esc(title)}</title>
<desc id="desc">${esc(desc)}</desc>
<style>${CSS}</style>
${defs()}
${extraDefs}
<rect width="${width}" height="${height}" fill="var(--plate)"/>
${body}
</svg>
`;
}

function text(x, y, value, attrs = {}) {
  const {
    size,
    weight,
    fill,
    anchor = "start",
    cls = "",
    family,
    opacity,
    letter,
  } = attrs;
  const a = [
    `x="${x}"`,
    `y="${y}"`,
    fill ? `fill="${fill}"` : "",
    size ? `font-size="${size}"` : "",
    weight ? `font-weight="${weight}"` : "",
    anchor !== "start" ? `text-anchor="${anchor}"` : "",
    family ? `font-family="${family}"` : "",
    opacity != null ? `opacity="${opacity}"` : "",
    letter ? `letter-spacing="${letter}"` : "",
    cls ? `class="${cls}"` : "",
  ]
    .filter(Boolean)
    .join(" ");
  return `<text ${a}>${esc(value)}</text>`;
}

function tspan(x, y, arr, attrs = {}) {
  const { size, weight, fill, cls = "", lh = 18, anchor = "start", family } = attrs;
  const a = [
    `x="${x}"`,
    `y="${y}"`,
    fill ? `fill="${fill}"` : "",
    size ? `font-size="${size}"` : "",
    weight ? `font-weight="${weight}"` : "",
    anchor !== "start" ? `text-anchor="${anchor}"` : "",
    family ? `font-family="${family}"` : "",
    cls ? `class="${cls}"` : "",
  ]
    .filter(Boolean)
    .join(" ");
  const spans = arr
    .map((line, i) => `<tspan x="${x}" dy="${i === 0 ? 0 : lh}">${esc(line)}</tspan>`)
    .join("");
  return `<text ${a}>${spans}</text>`;
}

function rect(x, y, w, h, attrs = {}) {
  const {
    r = 0,
    fill = "none",
    stroke,
    sw = 1,
    dash,
    opacity,
    cls = "",
    filter,
  } = attrs;
  const a = [
    `x="${x}"`,
    `y="${y}"`,
    `width="${w}"`,
    `height="${h}"`,
    r ? `rx="${r}"` : "",
    fill ? `fill="${fill}"` : "",
    stroke ? `stroke="${stroke}"` : "",
    sw !== 1 ? `stroke-width="${sw}"` : "",
    dash ? `stroke-dasharray="${dash}"` : "",
    opacity != null ? `opacity="${opacity}"` : "",
    cls ? `class="${cls}"` : "",
    filter ? `filter="${filter}"` : "",
  ]
    .filter(Boolean)
    .join(" ");
  return `<rect ${a}/>`;
}

function line(x1, y1, x2, y2, attrs = {}) {
  const { stroke = "var(--muted)", sw = 1.5, dash, marker, opacity, cls = "" } = attrs;
  const a = [
    `x1="${x1}"`,
    `y1="${y1}"`,
    `x2="${x2}"`,
    `y2="${y2}"`,
    `stroke="${stroke}"`,
    `stroke-width="${sw}"`,
    dash ? `stroke-dasharray="${dash}"` : "",
    marker ? `marker-end="url(#${MARKERS[marker]})"` : "",
    opacity != null ? `opacity="${opacity}"` : "",
    `stroke-linecap="round"`,
    cls ? `class="${cls}"` : "",
  ]
    .filter(Boolean)
    .join(" ");
  return `<line ${a}/>`;
}

function path(d, attrs = {}) {
  const { fill = "none", stroke = "var(--ink)", sw = 1.6, dash, marker, opacity, cls = "" } = attrs;
  const a = [
    `d="${d}"`,
    `fill="${fill}"`,
    `stroke="${stroke}"`,
    `stroke-width="${sw}"`,
    dash ? `stroke-dasharray="${dash}"` : "",
    marker ? `marker-end="url(#${MARKERS[marker]})"` : "",
    opacity != null ? `opacity="${opacity}"` : "",
    `stroke-linecap="round"`,
    `stroke-linejoin="round"`,
    cls ? `class="${cls}"` : "",
  ]
    .filter(Boolean)
    .join(" ");
  return `<path ${a}/>`;
}

function arrow(x1, y1, x2, y2, attrs = {}) {
  return line(x1, y1, x2, y2, { ...attrs, marker: attrs.marker || "muted" });
}

function pill(x, y, label, attrs = {}) {
  const {
    fg = "var(--muted)",
    bg = "transparent",
    stroke = "var(--hair)",
    h = 24,
    size = 11,
    mono = true,
    pad = 10,
  } = attrs;
  const char = mono ? 6.7 : 6.2;
  const w = Math.max(36, label.length * char + pad * 2);
  return `${rect(x, y, w, h, { r: h / 2, fill: bg, stroke, sw: 1 })}
${text(x + w / 2, y + h / 2 + size * 0.35, label, {
    size,
    anchor: "middle",
    fill: fg,
    cls: mono ? "mono" : "",
  })}`;
}

/* ------------------------------------------------------------------ */
/* Small geometric icons                                               */
/* ------------------------------------------------------------------ */

const ico = {
  person(x, y, s = 18, color = "var(--ink)") {
    const c = s / 2;
    return `<g stroke="${color}" fill="none" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
      <circle cx="${x + c}" cy="${y + s * 0.28}" r="${s * 0.16}"/>
      <path d="M ${x + s * 0.18} ${y + s * 0.9} q 0 -${s * 0.34} ${s * 0.32} -${s * 0.34} q ${s * 0.32} 0 ${s * 0.32} ${s * 0.34}"/>
    </g>`;
  },
  people(x, y, s = 18, color = "var(--ink)") {
    return `${ico.person(x, y, s, color)}${ico.person(x + s * 0.55, y + s * 0.08, s * 0.9, color)}`;
  },
  device(x, y, s = 18, color = "var(--ink)") {
    return `<g stroke="${color}" fill="none" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
      <rect x="${x}" y="${y}" width="${s}" height="${s * 1.25}" rx="${s * 0.12}"/>
      <line x1="${x + s * 0.2}" y1="${y + s * 1.02}" x2="${x + s * 0.8}" y2="${y + s * 1.02}"/>
    </g>`;
  },
  key(x, y, s = 18, color = "var(--key)") {
    return `<g stroke="${color}" fill="none" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
      <circle cx="${x + s * 0.3}" cy="${y + s * 0.35}" r="${s * 0.2}"/>
      <line x1="${x + s * 0.45}" y1="${y + s * 0.5}" x2="${x + s * 0.9}" y2="${y + s * 0.95}"/>
      <line x1="${x + s * 0.66}" y1="${y + s * 0.71}" x2="${x + s * 0.82}" y2="${y + s * 0.55}"/>
      <line x1="${x + s * 0.78}" y1="${y + s * 0.83}" x2="${x + s * 0.94}" y2="${y + s * 0.67}"/>
    </g>`;
  },
  lock(x, y, s = 18, color = "var(--ink)") {
    return `<g stroke="${color}" fill="none" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
      <rect x="${x + s * 0.12}" y="${y + s * 0.46}" width="${s * 0.76}" height="${s * 0.48}" rx="${s * 0.08}"/>
      <path d="M ${x + s * 0.28} ${y + s * 0.46} v -${s * 0.16} a ${s * 0.22} ${s * 0.22} 0 0 1 ${s * 0.44} 0 v ${s * 0.16}"/>
      <circle cx="${x + s * 0.5}" cy="${y + s * 0.7}" r="${s * 0.045}" fill="${color}" stroke="none"/>
    </g>`;
  },
  file(x, y, s = 18, color = "var(--ink)") {
    return `<g stroke="${color}" fill="none" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
      <path d="M ${x + s * 0.18} ${y + s * 0.08} h ${s * 0.42} l ${s * 0.22} ${s * 0.22} v ${s * 0.62} h -${s * 0.64} z"/>
      <path d="M ${x + s * 0.6} ${y + s * 0.08} v ${s * 0.22} h ${s * 0.22}"/>
      <line x1="${x + s * 0.3}" y1="${y + s * 0.52}" x2="${x + s * 0.66}" y2="${y + s * 0.52}"/>
      <line x1="${x + s * 0.3}" y1="${y + s * 0.68}" x2="${x + s * 0.56}" y2="${y + s * 0.68}"/>
    </g>`;
  },
  server(x, y, s = 18, color = "var(--ink)") {
    return `<g stroke="${color}" fill="none" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
      <rect x="${x + s * 0.1}" y="${y + s * 0.1}" width="${s * 0.8}" height="${s * 0.28}" rx="${s * 0.05}"/>
      <rect x="${x + s * 0.1}" y="${y + s * 0.46}" width="${s * 0.8}" height="${s * 0.28}" rx="${s * 0.05}"/>
      <circle cx="${x + s * 0.26}" cy="${y + s * 0.24}" r="${s * 0.035}" fill="${color}" stroke="none"/>
      <circle cx="${x + s * 0.26}" cy="${y + s * 0.6}" r="${s * 0.035}" fill="${color}" stroke="none"/>
    </g>`;
  },
  globe(x, y, s = 18, color = "var(--ink)") {
    return `<g stroke="${color}" fill="none" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
      <circle cx="${x + s * 0.5}" cy="${y + s * 0.5}" r="${s * 0.42}"/>
      <ellipse cx="${x + s * 0.5}" cy="${y + s * 0.5}" rx="${s * 0.18}" ry="${s * 0.42}"/>
      <line x1="${x + s * 0.08}" y1="${y + s * 0.5}" x2="${x + s * 0.92}" y2="${y + s * 0.5}"/>
    </g>`;
  },
  eye(x, y, s = 18, color = "var(--ink)") {
    return `<g stroke="${color}" fill="none" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
      <path d="M ${x + s * 0.08} ${y + s * 0.5} q ${s * 0.42} -${s * 0.38} ${s * 0.84} 0 q -${s * 0.42} ${s * 0.38} -${s * 0.84} 0 z"/>
      <circle cx="${x + s * 0.5}" cy="${y + s * 0.5}" r="${s * 0.13}"/>
    </g>`;
  },
  pen(x, y, s = 18, color = "var(--ink)") {
    return `<g stroke="${color}" fill="none" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
      <path d="M ${x + s * 0.18} ${y + s * 0.82} l ${s * 0.1} -${s * 0.26} l ${s * 0.46} -${s * 0.46} l ${s * 0.16} ${s * 0.16} l -${s * 0.46} ${s * 0.46} z"/>
      <line x1="${x + s * 0.28}" y1="${y + s * 0.56}" x2="${x + s * 0.44}" y2="${y + s * 0.72}"/>
    </g>`;
  },
  check(x, y, s = 18, color = "var(--ok)") {
    return `<path d="M ${x + s * 0.18} ${y + s * 0.52} l ${s * 0.22} ${s * 0.22} l ${s * 0.42} -${s * 0.48}" fill="none" stroke="${color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>`;
  },
  cross(x, y, s = 18, color = "var(--no)") {
    return `<g stroke="${color}" stroke-width="2" stroke-linecap="round">
      <line x1="${x + s * 0.2}" y1="${y + s * 0.2}" x2="${x + s * 0.8}" y2="${y + s * 0.8}"/>
      <line x1="${x + s * 0.8}" y1="${y + s * 0.2}" x2="${x + s * 0.2}" y2="${y + s * 0.8}"/>
    </g>`;
  },
  space(x, y, s = 18, color = "var(--ink)") {
    return `<g stroke="${color}" fill="none" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
      <rect x="${x + s * 0.1}" y="${y + s * 0.1}" width="${s * 0.8}" height="${s * 0.8}" rx="${s * 0.12}" stroke-dasharray="3 3"/>
      <circle cx="${x + s * 0.5}" cy="${y + s * 0.44}" r="${s * 0.12}"/>
      <path d="M ${x + s * 0.5} ${y + s * 0.56} v ${s * 0.18}"/>
    </g>`;
  },
  chunks(x, y, s = 18, color = "var(--ink)") {
    return `<g stroke="${color}" fill="none" stroke-width="1.6" stroke-linejoin="round">
      <rect x="${x}" y="${y + s * 0.12}" width="${s * 0.26}" height="${s * 0.76}" rx="${s * 0.05}"/>
      <rect x="${x + s * 0.37}" y="${y + s * 0.12}" width="${s * 0.26}" height="${s * 0.76}" rx="${s * 0.05}"/>
      <rect x="${x + s * 0.74}" y="${y + s * 0.12}" width="${s * 0.26}" height="${s * 0.76}" rx="${s * 0.05}"/>
    </g>`;
  },
};

/* ------------------------------------------------------------------ */
/* Diagram 1A — concentric plan                                        */
/* ------------------------------------------------------------------ */

function zonesA() {
  const width = 1100;
  const height = 720;
  const body = `
  ${text(40, 42, "FIG. 1A  /  ZONES", { cls: "label" })}
  ${text(40, 78, "Three rings of trust", { cls: "title" })}
  ${text(40, 102, "The outer ring is public. The inner ring is yours alone.", { cls: "body muted" })}

  <!-- Town frame -->
  ${rect(36, 124, 1028, 500, { r: 26, fill: "url(#townDots)", stroke: "var(--town)", sw: 1.5, dash: "10 7" })}
  ${rect(36, 124, 1028, 500, { r: 26, fill: "none", stroke: "var(--town)", sw: 1.5 })}
  ${rect(50, 138, 1000, 472, { r: 20, fill: "none", stroke: "var(--town)", sw: 0.75, opacity: 0.35 })}

  <!-- Town label -->
  ${pill(62, 146, "TOWN  /  PUBLIC", { fg: "var(--town)", bg: "var(--surface)", stroke: "var(--town)" })}
  ${text(62, 204, "Public broadcast", { size: 23, weight: 650 })}
  ${text(62, 228, "Anyone can read. Entries are signed and hash-chained.", { cls: "body muted" })}

  <g>
    ${ico.globe(934, 152, 20, "var(--town)")}
    ${text(962, 166, "anyone", { cls: "small" })}
    ${ico.eye(934, 182, 18, "var(--town)")}
    ${text(962, 195, "read", { cls: "small muted" })}
  </g>

  <!-- Castle wall -->
  ${rect(132, 244, 836, 330, { r: 22, fill: "url(#castleHatch)", stroke: "var(--castle)", sw: 6 })}
  ${rect(140, 252, 820, 314, { r: 18, fill: "none", stroke: "var(--castle)", sw: 1.2, opacity: 0.5 })}
  ${rect(132, 244, 836, 330, { r: 22, fill: "none", stroke: "var(--castle)", sw: 1 })}

  <!-- Castle label -->
  ${pill(158, 260, "CASTLE  /  SHARED", { fg: "var(--castle)", bg: "var(--surface)", stroke: "var(--castle)" })}
  ${text(158, 314, "Family and close members", { size: 21, weight: 650 })}
  ${text(158, 337, "Members read and write this zone. A mousehole can share one item.", { cls: "small muted" })}

  <g>
    ${ico.people(890, 262, 18, "var(--castle)")}
    ${text(870, 296, "members", { cls: "small muted", anchor: "end" })}
    ${ico.key(890, 318, 18, "var(--castle)")}
    ${text(870, 332, "member PUK", { cls: "small muted", anchor: "end" })}
  </g>

  <!-- Keep -->
  ${rect(342, 392, 416, 168, { r: 20, fill: "url(#keepCross)", stroke: "var(--keep)", sw: 6 })}
  ${rect(350, 400, 400, 152, { r: 16, fill: "none", stroke: "var(--keep)", sw: 1.2, opacity: 0.5 })}
  ${rect(342, 392, 416, 168, { r: 20, fill: "none", stroke: "var(--keep)", sw: 1 })}

  ${pill(366, 408, "KEEP  /  PRINCIPAL ONLY", { fg: "var(--keep)", bg: "var(--surface)", stroke: "var(--keep)" })}
  ${text(366, 458, "Your private refuge", { size: 21, weight: 650 })}
  ${text(366, 482, "Only your devices can read it. The Castle has no key path in.", { cls: "small muted" })}

  ${ico.device(368, 508, 18, "var(--keep)")}
  ${text(396, 521, "device key", { cls: "small mono" })}
  ${ico.key(596, 508, 18, "var(--key)")}
  ${text(624, 521, "3-of-5 recovery", { cls: "small mono" })}

  <!-- bottom notes -->
  ${text(132, 598, "Castle wall", { cls: "small mono", fill: "var(--castle)" })}
  ${text(132, 616, "epoch key wraps object keys", { cls: "small muted" })}
  ${text(968, 598, "Keep wall", { cls: "small mono", fill: "var(--keep)", anchor: "end" })}
  ${text(968, 616, "device keys + recovery shares", { cls: "small muted", anchor: "end" })}

  <!-- storage substrate -->
  ${rect(36, 648, 1028, 40, { r: 10, fill: "var(--slate-soft)", stroke: "var(--slate)", sw: 1, dash: "4 4" })}
  ${ico.server(54, 657, 18, "var(--slate)")}
  ${text(82, 672, "UNTRUSTED STORAGE", { cls: "mono-sm", fill: "var(--slate)", letter: "0.12em" })}
  ${text(252, 672, "PDS or Space host: records + blobs", { cls: "small muted" })}
  ${text(930, 672, "no usable zone keys", { cls: "mono-sm", fill: "var(--slate)", anchor: "end" })}
  `;
  return svg({
    width,
    height,
    title: "Concentric zones: Town outside, Castle inside, Keep at the center",
    desc: "Town is public and readable by anyone. Castle is shared with members and protected by a Castle epoch key. Keep is principal-only and protected by device keys and a three-of-five recovery quorum. All three sit on an untrusted PDS or Space host that holds records and blobs but no usable zone keys.",
    body,
  });
}

/* ------------------------------------------------------------------ */
/* Diagram 1B — transect                                               */
/* ------------------------------------------------------------------ */

function zonesB() {
  const width = 1100;
  const height = 720;
  const body = `
  ${text(40, 42, "FIG. 1B  /  ZONES", { cls: "label" })}
  ${text(40, 78, "A transect through the trust boundary", { cls: "title" })}
  ${text(40, 102, "Depth, not distance: each step inward narrows the audience.", { cls: "body muted" })}

  <!-- axis -->
  <text transform="translate(58 410) rotate(-90)" font-size="11" letter-spacing="0.14em" fill="var(--muted)" class="mono">NARROWER AUDIENCE</text>
  ${line(92, 148, 92, 628, { stroke: "var(--hair)", sw: 1.5 })}
  ${line(92, 148, 92, 620, { stroke: "var(--muted)", sw: 1.5, marker: "muted" })}
  ${text(92, 136, "public", { cls: "small mono", anchor: "middle" })}
  ${text(92, 650, "private", { cls: "small mono", anchor: "middle" })}

  <!-- Town band -->
  ${rect(150, 140, 860, 132, { r: 18, fill: "url(#townDots)", stroke: "var(--town)", sw: 1.8 })}
  ${pill(174, 158, "TOWN  /  PUBLIC", { fg: "var(--town)", bg: "var(--surface)", stroke: "var(--town)" })}
  ${text(174, 208, "Public broadcast", { size: 22, weight: 650 })}
  ${text(174, 232, "Anyone can read. Signed entries make tampering visible.", { cls: "body muted" })}
  ${ico.globe(944, 158, 22, "var(--town)")}
  ${text(932, 196, "anyone", { cls: "small", anchor: "end" })}
  ${text(932, 214, "can read", { cls: "small muted", anchor: "end" })}
  ${text(970, 252, "server sees: plaintext", { cls: "small mono", fill: "var(--town)", anchor: "end" })}

  <!-- Castle band -->
  ${rect(190, 292, 780, 150, { r: 18, fill: "url(#castleHatch)", stroke: "var(--castle)", sw: 5 })}
  ${pill(214, 310, "CASTLE  /  SHARED", { fg: "var(--castle)", bg: "var(--surface)", stroke: "var(--castle)" })}
  ${text(214, 360, "Family and close members", { size: 22, weight: 650 })}
  ${text(214, 384, "Members read and write. A mousehole shares one object at a time.", { cls: "body muted" })}
  ${ico.people(944, 310, 20, "var(--castle)")}
  ${text(932, 348, "members", { cls: "small", anchor: "end" })}
  ${text(932, 366, "read + write", { cls: "small muted", anchor: "end" })}
  ${text(944, 422, "server sees: ciphertext + metadata", { cls: "small mono", fill: "var(--castle)", anchor: "end" })}

  <!-- Keep band -->
  ${rect(230, 462, 700, 162, { r: 18, fill: "url(#keepCross)", stroke: "var(--keep)", sw: 5 })}
  ${pill(254, 480, "KEEP  /  PRINCIPAL ONLY", { fg: "var(--keep)", bg: "var(--surface)", stroke: "var(--keep)" })}
  ${text(254, 530, "Your private refuge", { size: 22, weight: 650 })}
  ${text(254, 554, "Only your devices can read it. The Castle has no key path in.", { cls: "body muted" })}
  ${ico.device(886, 492, 22, "var(--keep)")}
  ${text(874, 530, "your devices", { cls: "small", anchor: "end" })}
  ${text(874, 548, "read + write", { cls: "small muted", anchor: "end" })}
  ${text(904, 604, "server sees: ciphertext + metadata", { cls: "small mono", fill: "var(--keep)", anchor: "end" })}

  <!-- connecting ticks -->
  ${line(92, 206, 150, 206, { stroke: "var(--town)", sw: 1.5, dash: "3 4" })}
  ${line(92, 367, 190, 367, { stroke: "var(--castle)", sw: 1.5, dash: "3 4" })}
  ${line(92, 543, 230, 543, { stroke: "var(--keep)", sw: 1.5, dash: "3 4" })}

  ${text(550, 674, "Each band is a key boundary. The PDS sits beneath all three.", { cls: "small muted", anchor: "middle" })}
  `;
  return svg({
    width,
    height,
    title: "Zone transect: public Town, shared Castle, private Keep",
    desc: "Three stacked bands narrow from Town, readable by anyone, through Castle, readable and writable by members, to Keep, readable only by the principal's devices. The PDS sees Town plaintext and Castle/Keep ciphertext plus metadata.",
    body,
  });
}

/* ------------------------------------------------------------------ */
/* Diagram 1C — gate chain                                             */
/* ------------------------------------------------------------------ */

function zonesC() {
  const width = 1100;
  const height = 720;
  const gate = (x, color, label, action, proof) => `
    ${rect(x - 26, 246, 8, 220, { r: 3, fill: "var(--surface)", stroke: color, sw: 2.5 })}
    ${rect(x + 18, 246, 8, 220, { r: 3, fill: "var(--surface)", stroke: color, sw: 2.5 })}
    ${rect(x - 30, 238, 60, 14, { r: 4, fill: "var(--surface)", stroke: color, sw: 2.5 })}
    ${rect(x - 10, 280, 20, 150, { r: 8, fill: "var(--surface)", stroke: color, sw: 1.5, opacity: 0.7 })}
    ${text(x, 216, label, { size: 12, weight: 650, fill: color, anchor: "middle", cls: "mono" })}
    ${text(x, 498, action, { size: 12, weight: 650, anchor: "middle" })}
    ${tspan(x, 518, proof, { size: 11.5, fill: "var(--muted)", anchor: "middle", lh: 16 })}
  `;

  const body = `
  ${text(40, 42, "FIG. 1C  /  ZONES", { cls: "label" })}
  ${text(40, 78, "Three gates, three independent checks", { cls: "title" })}
  ${text(40, 102, "You pass the Town gate, then the Castle gate. The Keep gate has its own key.", { cls: "body muted" })}

  ${rect(40, 154, 1020, 48, { r: 10, fill: "var(--slate-soft)", stroke: "var(--hair)", sw: 1 })}
  ${ico.eye(58, 168, 18, "var(--slate)")}
  ${text(86, 183, "The PDS can withhold, reorder, or delete. The checks below are what it cannot forge.", { cls: "small" })}

  <!-- path -->
  ${line(76, 360, 1024, 360, { stroke: "var(--ink)", sw: 2, marker: "ink" })}
  ${text(76, 334, "you / your client", { cls: "small mono" })}
  ${text(1024, 334, "your data", { cls: "small mono", anchor: "end" })}

  ${gate(300, "var(--town)", "TOWN GATE", "verify", ["pinned TAK", "manifest + hash chain"])}
  ${gate(550, "var(--castle)", "CASTLE GATE", "unwrap", ["member PUK", "K_castle_epoch"])}
  ${gate(800, "var(--keep)", "KEEP GATE", "unwrap", ["device key", "or 3-of-5 recovery"])}

  ${ico.check(284, 236, 16, "var(--town)")}
  ${ico.key(534, 236, 16, "var(--castle)")}
  ${ico.lock(784, 236, 16, "var(--keep)")}

  <!-- blocked path -->
  ${text(550, 570, "A Castle member can enter the Castle, but not the Keep.", { cls: "small", anchor: "middle" })}
  ${path("M 550 590 L 660 590 L 660 520", { stroke: "var(--keep)", sw: 1.5, dash: "5 5", marker: "keep" })}
  ${rect(650, 500, 20, 20, { r: 3, fill: "var(--surface)", stroke: "var(--keep)", sw: 2 })}
  ${path("M 650 510 L 670 510 M 660 500 L 660 520", { stroke: "var(--keep)", sw: 2 })}
  ${text(684, 590, "no Castle-side wrap of Keep keys  (R2)", { cls: "small", fill: "var(--keep)" })}
  ${text(684, 608, "Castle compromise does not open the Keep.", { cls: "small muted" })}

  <!-- legend -->
  ${text(76, 650, "READ", { cls: "label" })}
  ${text(76, 672, "Town: anyone. Castle: members. Keep: principal devices.", { cls: "small muted" })}
  ${text(736, 650, "WRITE", { cls: "label" })}
  ${text(736, 672, "Town: Publisher. Castle: members. Keep: devices.", { cls: "small muted" })}
  `;
  return svg({
    width,
    height,
    title: "Gate chain: Town verification, Castle unwrap, Keep unwrap",
    desc: "A client verifies the pinned Town authority key and manifest hash chain, then unwraps the Castle epoch key with a member per-user key, then unwraps the Keep epoch key with a principal device key or a three-of-five recovery quorum. A Castle member cannot pass the Keep gate because no Castle key wraps a Keep key.",
    body,
  });
}

/* ------------------------------------------------------------------ */
/* Diagram 2A — one host, two repos                                    */
/* ------------------------------------------------------------------ */

function atprotoA() {
  const width = 1100;
  const height = 720;
  const body = `
  ${text(40, 42, "FIG. 2A  /  ATPROTO", { cls: "label" })}
  ${text(40, 78, "One host, two kinds of repo", { cls: "title" })}
  ${text(40, 102, "A PDS can hold a public repo and a permissioned Space. Both are untrusted storage.", { cls: "body muted" })}

  <!-- client -->
  ${rect(36, 186, 210, 310, { r: 16, fill: "var(--surface)", stroke: "var(--ink)", sw: 1.5 })}
  ${ico.device(58, 210, 26, "var(--ink)")}
  ${text(58, 266, "Your client", { size: 18, weight: 650 })}
  ${text(58, 290, "holds the keys", { cls: "small" })}
  ${text(58, 308, "seals and opens", { cls: "small muted" })}
  ${text(58, 326, "verifies Town", { cls: "small muted" })}
  ${ico.key(58, 360, 20, "var(--key)")}
  ${text(88, 374, "TAK + device keys", { cls: "small mono" })}
  ${rect(58, 402, 164, 66, { r: 10, fill: "var(--key-soft)", stroke: "var(--key)", sw: 1 })}
  ${text(70, 426, "The host never", { cls: "small" })}
  ${text(70, 444, "gets these keys.", { cls: "small" })}
  ${text(70, 462, "Ciphertext only.", { cls: "small mono", fill: "var(--key)" })}

  <!-- host -->
  ${rect(280, 120, 560, 520, { r: 18, fill: "var(--slate-soft)", stroke: "var(--slate)", sw: 2, dash: "8 5" })}
  ${ico.server(302, 138, 20, "var(--slate)")}
  ${text(332, 154, "ATProto host  /  untrusted", { size: 16, weight: 650 })}
  ${text(332, 174, "your DID + handle resolve here", { cls: "small muted" })}
  ${text(818, 154, "no usable keys", { cls: "mono-sm", fill: "var(--slate)", anchor: "end" })}

  <!-- public repo -->
  ${rect(306, 198, 508, 186, { r: 14, fill: "var(--surface)", stroke: "var(--town)", sw: 1.5 })}
  ${pill(326, 212, "PUBLIC REPO", { fg: "var(--town)", bg: "var(--surface)", stroke: "var(--town)" })}
  ${text(326, 260, "records", { cls: "small mono", fill: "var(--town)" })}
  ${text(326, 280, "manifest, entry, profile", { cls: "small" })}
  ${text(326, 298, "plaintext in Town", { cls: "small muted" })}
  ${line(326, 312, 526, 312, { stroke: "var(--hair)", sw: 1 })}
  ${text(326, 336, "blobs", { cls: "small mono", fill: "var(--town)" })}
  ${text(326, 356, "media + encrypted objects", { cls: "small" })}
  ${ico.globe(752, 216, 20, "var(--town)")}
  ${text(736, 230, "public read", { cls: "small", anchor: "end" })}
  ${text(736, 248, "sync.getBlob", { cls: "small mono", anchor: "end", fill: "var(--muted)" })}

  <!-- space repo -->
  ${rect(306, 414, 508, 190, { r: 14, fill: "var(--surface)", stroke: "var(--castle)", sw: 1.8, dash: "7 4" })}
  ${pill(326, 428, "SPACE  /  PERMISSIONED REPO", { fg: "var(--castle)", bg: "var(--surface)", stroke: "var(--castle)" })}
  ${text(326, 476, "records", { cls: "small mono", fill: "var(--castle)" })}
  ${text(326, 496, "Castle / Keep index", { cls: "small" })}
  ${text(326, 514, "space-scoped, not public", { cls: "small muted" })}
  ${line(326, 528, 526, 528, { stroke: "var(--hair)", sw: 1 })}
  ${text(326, 552, "blobs", { cls: "small mono", fill: "var(--castle)" })}
  ${text(326, 572, "ciphertext only", { cls: "small" })}
  ${ico.space(752, 432, 20, "var(--castle)")}
  ${text(736, 446, "space credential", { cls: "small", anchor: "end" })}
  ${text(736, 464, "space.getBlob", { cls: "small mono", anchor: "end", fill: "var(--muted)" })}

  <!-- readers -->
  ${rect(868, 198, 196, 120, { r: 12, fill: "var(--surface)", stroke: "var(--hair)", sw: 1 })}
  ${ico.people(886, 214, 20, "var(--ink)")}
  ${text(916, 228, "public readers", { cls: "small", weight: 650 })}
  ${text(886, 260, "anyone, relays,", { cls: "small muted" })}
  ${text(886, 278, "AppViews", { cls: "small muted" })}
  ${text(886, 300, "no credential", { cls: "small mono" })}

  ${rect(868, 414, 196, 144, { r: 12, fill: "var(--surface)", stroke: "var(--hair)", sw: 1 })}
  ${ico.people(886, 430, 20, "var(--castle)")}
  ${text(916, 444, "space members", { cls: "small", weight: 650 })}
  ${text(886, 476, "authority DID", { cls: "small muted" })}
  ${text(886, 494, "credential required", { cls: "small muted" })}
  ${text(886, 520, "member or guest", { cls: "small mono" })}

  <!-- arrows -->
  ${arrow(246, 340, 280, 340, { stroke: "var(--ink)", sw: 2, marker: "ink" })}
  ${pill(250, 300, "StorageAdapter", { fg: "var(--ink)", bg: "var(--surface)", stroke: "var(--hair)" })}

  ${arrow(814, 264, 868, 264, { stroke: "var(--town)", sw: 1.8, marker: "town" })}
  ${text(840, 250, "read", { cls: "small mono", fill: "var(--town)", anchor: "middle" })}

  ${arrow(868, 480, 814, 480, { stroke: "var(--castle)", sw: 1.8, marker: "castle" })}
  ${text(842, 466, "read", { cls: "small mono", fill: "var(--castle)", anchor: "middle" })}
  ${pill(690, 492, "credential", { fg: "var(--castle)", bg: "var(--surface)", stroke: "var(--castle)" })}

  <!-- blocked public path to space -->
  ${line(966, 318, 966, 414, { stroke: "var(--slate)", sw: 1.5, dash: "5 5" })}
  ${rect(956, 354, 20, 20, { r: 3, fill: "var(--surface)", stroke: "var(--slate)", sw: 2 })}
  ${path("M 956 364 L 976 364 M 966 354 L 966 374", { stroke: "var(--slate)", sw: 2 })}
  ${text(966, 396, "no public getBlob", { cls: "small mono", fill: "var(--slate)", anchor: "middle" })}

  ${text(550, 668, "A Space is access control, not confidentiality. keytog encrypts Castle and Keep anyway.", { cls: "small muted", anchor: "middle" })}
  ${text(550, 688, "It can be hosted by the same PDS or a separate Space Host.", { cls: "small muted", anchor: "middle" })}
  `;
  return svg({
    width,
    height,
    title: "ATProto PDS with a public repo and a permissioned Space",
    desc: "The client holds keys and talks to an untrusted ATProto host through a storage adapter. The host contains a public repo with plaintext Town records and blobs, and a separate permissioned Space repo with encrypted Castle and Keep records and blobs. Public readers can read the public repo but cannot use public blob endpoints for Space-only blobs; Space members need a Space credential.",
    body,
  });
}

/* ------------------------------------------------------------------ */
/* Diagram 2B — public repo vs Space                                   */
/* ------------------------------------------------------------------ */

function atprotoB() {
  const width = 1100;
  const height = 720;
  const row = (x, y, label, value, sub) => `
    ${text(x, y, label, { cls: "label" })}
    ${text(x, y + 24, value, { cls: "body" })}
    ${sub ? text(x, y + 44, sub, { cls: "small muted" }) : ""}
  `;

  const body = `
  ${text(40, 42, "FIG. 2B  /  ATPROTO", { cls: "label" })}
  ${text(40, 78, "Public repo vs Space", { cls: "title" })}
  ${text(40, 102, "Same host, different access path. Neither one is a confidentiality boundary.", { cls: "body muted" })}

  <!-- public column -->
  ${rect(40, 138, 470, 462, { r: 16, fill: "var(--surface)", stroke: "var(--town)", sw: 1.5 })}
  ${pill(60, 154, "PUBLIC REPO", { fg: "var(--town)", bg: "var(--surface)", stroke: "var(--town)" })}
  ${ico.globe(470, 154, 20, "var(--town)")}
  ${text(60, 204, "Open by default", { size: 21, weight: 650 })}
  ${text(60, 228, "The repo your DID points at, readable by anyone.", { cls: "small muted" })}

  ${line(60, 248, 490, 248, { stroke: "var(--hair)", sw: 1 })}
  ${row(60, 278, "WHO CAN REACH IT", "Anyone with the repo DID or handle", "public readers, relays, AppViews")}
  ${line(60, 314, 490, 314, { stroke: "var(--hair)", sw: 1 })}
  ${row(60, 344, "RECORDS", "Signed records, public read", "manifest, entry, profile")}
  ${line(60, 380, 490, 380, { stroke: "var(--hair)", sw: 1 })}
  ${row(60, 410, "BLOBS", "sync.getBlob / listBlobs", "public content-addressed bytes")}
  ${line(60, 446, 490, 446, { stroke: "var(--hair)", sw: 1 })}
  ${row(60, 476, "WHAT THE HOST SEES", "Town plaintext; Castle / Keep ciphertext", "the host can read Town by design")}
  ${line(60, 512, 490, 512, { stroke: "var(--hair)", sw: 1 })}
  ${row(60, 542, "KEYTOG USES IT FOR", "Town", "and optionally encrypted Castle / Keep")}

  <!-- space column -->
  ${rect(590, 138, 470, 462, { r: 16, fill: "var(--surface)", stroke: "var(--castle)", sw: 1.8, dash: "8 5" })}
  ${pill(610, 154, "SPACE", { fg: "var(--castle)", bg: "var(--surface)", stroke: "var(--castle)" })}
  ${ico.space(1020, 154, 20, "var(--castle)")}
  ${text(610, 204, "Permissioned by default", { size: 21, weight: 650 })}
  ${text(610, 228, "A separate repo with its own authority and members.", { cls: "small muted" })}

  ${line(610, 248, 1040, 248, { stroke: "var(--hair)", sw: 1 })}
  ${row(610, 278, "WHO CAN REACH IT", "Members with a Space credential", "authority DID controls access")}
  ${line(610, 314, 1040, 314, { stroke: "var(--hair)", sw: 1 })}
  ${row(610, 344, "RECORDS", "Space-scoped records, not public", "same record model, different access")}
  ${line(610, 380, 1040, 380, { stroke: "var(--hair)", sw: 1 })}
  ${row(610, 410, "BLOBS", "space.getBlob, not public sync", "excluded from public sync on compliant hosts")}
  ${line(610, 446, 1040, 446, { stroke: "var(--hair)", sw: 1 })}
  ${row(610, 476, "WHAT THE HOST SEES", "Ciphertext + metadata", "the host still serves the bytes")}
  ${line(610, 512, 1040, 512, { stroke: "var(--hair)", sw: 1 })}
  ${row(610, 542, "KEYTOG USES IT FOR", "Castle; optionally Keep", "metadata isolation, not encryption")}

  <!-- mapping strip -->
  ${text(40, 624, "WHERE EACH ZONE LIVES", { cls: "label" })}
  ${pill(40, 638, "TOWN  →  PUBLIC REPO", { fg: "var(--town)", bg: "var(--town-soft)", stroke: "var(--town)" })}
  ${pill(300, 638, "CASTLE  →  SPACE OR PUBLIC + ENCRYPTED", { fg: "var(--castle)", bg: "var(--castle-soft)", stroke: "var(--castle)" })}
  ${pill(700, 638, "KEEP  →  SPACE OR PUBLIC + ENCRYPTED", { fg: "var(--keep)", bg: "var(--keep-soft)", stroke: "var(--keep)" })}

  ${rect(40, 676, 1020, 30, { r: 8, fill: "var(--slate-soft)", stroke: "var(--hair)", sw: 1 })}
  ${text(56, 696, "Access control is not confidentiality. The host can read what it serves; keytog encrypts before upload.", { cls: "small muted" })}
  `;
  return svg({
    width,
    height,
    title: "Public repo compared with an ATProto Space",
    desc: "A public repo is readable by anyone with the DID or handle and serves blobs through public sync endpoints. A Space is a separate permissioned repo with an authority DID, members, and space credentials; public sync endpoints do not serve space-only blobs. The host still sees the bytes it stores. keytog encrypts Castle and Keep before upload either way.",
    body,
  });
}

/* ------------------------------------------------------------------ */
/* Diagram 2C — blob lifecycle                                         */
/* ------------------------------------------------------------------ */

function atprotoC() {
  const width = 1100;
  const height = 720;
  const lane = (y, label, icon) => `
    ${line(40, y + 80, 1060, y + 80, { stroke: "var(--hair)", sw: 1 })}
    ${icon(40, y + 22, 18, "var(--muted)")}
    ${text(68, y + 36, label, { cls: "mono-sm", fill: "var(--muted)", letter: "0.12em" })}
  `;
  const box = (x, y, w, h, title, sub, color = "var(--ink)") => `
    ${rect(x, y, w, h, { r: 9, fill: "var(--surface)", stroke: color, sw: 1.2 })}
    ${text(x + 12, y + 24, title, { size: 13, weight: 650 })}
    ${text(x + 12, y + 44, sub, { size: 11.5, fill: "var(--muted)" })}
  `;

  const cols = [190, 380, 570, 760, 930];
  const steps = ["1  UPLOAD", "2  REFERENCE", "3  ASSOCIATE", "4  READ", "5  COLLECT"];
  const body = `
  ${text(40, 42, "FIG. 2C  /  ATPROTO", { cls: "label" })}
  ${text(40, 78, "The blob lifecycle", { cls: "title" })}
  ${text(40, 102, "A record is the index. The blob is the bytes. They move separately.", { cls: "body muted" })}

  ${cols.map((x, i) => `${text(x + 70, 132, steps[i], { cls: "mono-sm", fill: i === 3 ? "var(--castle)" : "var(--muted)", anchor: "middle" })}${line(x + 70, 144, x + 70, 610, { stroke: "var(--hair)", sw: 1, dash: "2 6" })}`).join("")}

  ${lane(150, "CLIENT", ico.device)}
  ${lane(270, "PDS TEMP", ico.server)}
  ${lane(390, "REPO", ico.file)}
  ${lane(510, "READER", ico.eye)}

  <!-- step 1 -->
  ${box(190, 164, 142, 56, "your client", "holds keys", "var(--ink)")}
  ${box(190, 284, 142, 56, "temp blob", "hours only", "var(--slate)")}
  ${arrow(261, 220, 261, 284, { stroke: "var(--ink)", sw: 1.6, marker: "ink" })}
  ${text(270, 256, "uploadBlob", { cls: "small mono" })}

  <!-- step 2 -->
  ${box(380, 164, 142, 56, "createRecord", "blobs[] + CID", "var(--ink)")}
  ${box(380, 404, 142, 56, "record", "references blob", "var(--town)")}
  ${arrow(451, 220, 451, 404, { stroke: "var(--ink)", sw: 1.6, marker: "ink" })}
  ${text(460, 310, "createRecord", { cls: "small mono" })}
  ${text(460, 328, "atomic reference", { cls: "small muted" })}

  <!-- step 3 -->
  ${box(570, 284, 142, 56, "temp blob", "still temporary", "var(--slate)")}
  ${box(570, 404, 142, 56, "blob linked", "to the record", "var(--castle)")}
  ${arrow(641, 340, 641, 404, { stroke: "var(--castle)", sw: 1.6, marker: "castle" })}
  ${text(650, 376, "associate", { cls: "small mono" })}
  ${arrow(522, 432, 570, 432, { stroke: "var(--castle)", sw: 1.4, marker: "castle" })}

  <!-- step 4 -->
  ${box(760, 404, 142, 56, "public or Space", "reachable now", "var(--castle)")}
  ${box(760, 524, 142, 56, "reader", "credential if Space", "var(--ink)")}
  ${arrow(831, 460, 831, 524, { stroke: "var(--castle)", sw: 1.6, marker: "castle" })}
  ${text(840, 488, "getBlob", { cls: "small mono" })}
  ${text(840, 506, "public / space", { cls: "small muted" })}

  <!-- step 5 -->
  ${box(940, 284, 120, 56, "unreferenced", "GC after hours", "var(--slate)")}
  ${text(1000, 368, "deleted from temp storage", { cls: "small muted", anchor: "middle" })}

  ${rect(40, 642, 1020, 52, { r: 10, fill: "var(--slate-soft)", stroke: "var(--hair)", sw: 1 })}
  ${ico.file(56, 656, 18, "var(--slate)")}
  ${text(84, 670, "A repo export is not a blob backup.", { size: 13, weight: 650 })}
  ${text(84, 688, "CAR exports records. Fetch blobs separately; verify each CID by re-hashing.", { cls: "small muted" })}
  `;
  return svg({
    width,
    height,
    title: "Blob lifecycle: upload, reference, associate, read, collect",
    desc: "The client uploads a blob to temporary storage, creates a record that references the blob CID, and the host associates the blob with the public repo or the Space. Readers fetch public blobs through sync.getBlob and Space blobs through space.getBlob with a credential. Unreferenced temporary blobs are garbage-collected. A repo CAR export contains records but not blobs, so blobs need a separate backup pass.",
    body,
  });
}

/* ------------------------------------------------------------------ */
/* Diagram 3A — two views                                              */
/* ------------------------------------------------------------------ */

function encryptionA() {
  const width = 1100;
  const height = 720;
  const blob = (x, y, label) => `
    ${rect(x, y, 92, 92, { r: 10, fill: "url(#cipherDots)", stroke: "var(--slate)", sw: 1.2 })}
    ${text(x + 46, y + 54, label, { size: 10.5, fill: "var(--slate)", anchor: "middle", cls: "mono" })}
  `;
  const body = `
  ${text(40, 42, "FIG. 3A  /  ENCRYPTION", { cls: "label" })}
  ${text(40, 78, "The same object, two views", { cls: "title" })}
  ${text(40, 102, "You see a file. The host sees fixed-size chunks and an index record.", { cls: "body muted" })}

  <!-- left panel -->
  ${rect(40, 140, 460, 400, { r: 16, fill: "var(--surface)", stroke: "var(--hair)", sw: 1.2 })}
  ${pill(60, 156, "ON YOUR DEVICE", { fg: "var(--ink)", bg: "var(--surface)", stroke: "var(--hair)" })}
  ${ico.file(64, 190, 42, "var(--ink)")}
  ${text(64, 270, "tax-2025.pdf", { size: 21, weight: 650 })}
  ${text(64, 294, "2.7 MB  ·  plaintext  ·  readable", { cls: "small muted" })}

  ${rect(64, 318, 412, 92, { r: 10, fill: "var(--plate)", stroke: "var(--hair)", sw: 1 })}
  ${text(78, 342, "name, type, bytes", { cls: "small mono", fill: "var(--muted)" })}
  ${line(78, 356, 350, 356, { stroke: "var(--hair)", sw: 1 })}
  ${line(78, 370, 430, 370, { stroke: "var(--hair)", sw: 1 })}
  ${line(78, 384, 390, 384, { stroke: "var(--hair)", sw: 1 })}
  ${line(78, 398, 300, 398, { stroke: "var(--hair)", sw: 1 })}

  ${ico.key(64, 438, 24, "var(--key)")}
  ${text(96, 454, "DEK", { cls: "mono-sm", fill: "var(--key)", weight: 650 })}
  ${text(96, 472, "one random key per object", { cls: "small muted" })}
  ${text(64, 506, "you hold the key. the host never does.", { cls: "small muted" })}

  <!-- right panel -->
  ${rect(600, 140, 460, 400, { r: 16, fill: "var(--surface)", stroke: "var(--hair)", sw: 1.2 })}
  ${pill(620, 156, "ON THE PDS / SPACE", { fg: "var(--slate)", bg: "var(--surface)", stroke: "var(--slate)" })}
  ${text(620, 202, "4 × 1 MiB blobs", { size: 18, weight: 650 })}
  ${text(620, 224, "bucket 4: true count is 3, padded to 4", { cls: "small muted" })}

  ${blob(620, 244, "1 MiB")}
  ${blob(728, 244, "1 MiB")}
  ${blob(620, 344, "1 MiB")}
  ${blob(728, 344, "1 MiB")}

  ${rect(840, 244, 200, 192, { r: 10, fill: "var(--plate)", stroke: "var(--hair)", sw: 1 })}
  ${text(854, 268, "index record", { cls: "mono-sm", fill: "var(--muted)" })}
  ${tspan(854, 292, [
    "objectId: 6f2a…",
    "epoch: 7",
    "blobs: [4 CIDs]",
    "wrappedDek: 80 B",
  ], { size: 11, family: "ui-monospace, SFMono-Regular, Menlo, monospace", lh: 22 })}
  ${text(1040, 518, "no filename  ·  no true size", { cls: "small mono", fill: "var(--slate)", anchor: "end" })}

  <!-- transform -->
  ${line(500, 312, 600, 312, { stroke: "var(--key)", sw: 1.8, marker: "key" })}
  ${text(550, 296, "seal", { cls: "small mono", fill: "var(--key)", anchor: "middle" })}
  ${line(600, 382, 500, 382, { stroke: "var(--key)", sw: 1.8, marker: "key" })}
  ${text(550, 402, "open", { cls: "small mono", fill: "var(--key)", anchor: "middle" })}
  ${ico.lock(538, 330, 24, "var(--key)")}

  <!-- what the host learns -->
  ${rect(40, 566, 490, 96, { r: 12, fill: "var(--slate-soft)", stroke: "var(--hair)", sw: 1 })}
  ${ico.eye(58, 582, 18, "var(--slate)")}
  ${text(86, 596, "The host learns", { size: 13, weight: 650 })}
  ${text(58, 624, "bucket count  ·  write time  ·  CIDs  ·  record keys", { cls: "small" })}
  ${text(58, 644, "enough to see that something was written; not what it says.", { cls: "small muted" })}

  ${rect(570, 566, 490, 96, { r: 12, fill: "var(--key-soft)", stroke: "var(--key)", sw: 1 })}
  ${ico.lock(588, 582, 18, "var(--key)")}
  ${text(616, 596, "The host does not learn", { size: 13, weight: 650 })}
  ${text(588, 624, "filename  ·  plaintext  ·  exact size  ·  MIME type", { cls: "small" })}
  ${text(588, 644, "the bucket narrows the size range; it does not reveal the exact length.", { cls: "small muted" })}

  ${text(550, 696, "The record is the index. The blobs are the bytes. Both sit on untrusted storage.", { cls: "small muted", anchor: "middle" })}
  `;
  return svg({
    width,
    height,
    title: "Two views of an encrypted object: plaintext on the device, ciphertext chunks on the PDS",
    desc: "On the device, the file has a name, a MIME type, a true size, and readable plaintext, protected by a per-object data encryption key. On the PDS or Space, the same object is four one-mebibyte ciphertext blobs plus an index record containing object ID, epoch, blob CIDs, and a wrapped data encryption key. The host learns the padded bucket count, write time, CIDs, and record keys, but not the filename, plaintext, exact size, or MIME type.",
    body,
  });
}

/* ------------------------------------------------------------------ */
/* Diagram 3B — encryption pipeline                                    */
/* ------------------------------------------------------------------ */

function encryptionB() {
  const width = 1100;
  const height = 720;
  const stage = (x, n, title, lines, icon, color = "var(--ink)") => `
    ${text(x + 90, 142, n, { cls: "mono-sm", fill: "var(--muted)", anchor: "middle" })}
    ${rect(x, 158, 180, 210, { r: 14, fill: "var(--surface)", stroke: "var(--hair)", sw: 1.2 })}
    ${icon(x + 76, 184, 28, color)}
    ${text(x + 90, 248, title, { size: 18, weight: 650, anchor: "middle" })}
    ${tspan(x + 90, 276, lines, { size: 12, fill: "var(--muted)", anchor: "middle", lh: 20 })}
  `;

  const body = `
  ${text(40, 42, "FIG. 3B  /  ENCRYPTION", { cls: "label" })}
  ${text(40, 78, "From file to record", { cls: "title" })}
  ${text(40, 102, "Five steps. Each blob is sealed on its own; the record ties them together.", { cls: "body muted" })}

  ${stage(40, "01", "File", ["name + bytes", "plaintext", "2.7 MB"], ico.file)}
  ${stage(240, "02", "Chunk", ["exactly 1 MiB", "bucket 1 / 2 / 4", "true count hidden"], ico.chunks)}
  ${stage(440, "03", "Seal", ["XChaCha20", "24 B nonce", "16 B tag"], ico.lock, "var(--key)")}
  ${stage(640, "04", "Upload", ["uploadBlob", "temp → repo", "then reference"], ico.server, "var(--slate)")}
  ${stage(840, "05", "Record", ["blobs[]", "objectId + epoch", "wrappedDek"], ico.file, "var(--town)")}

  ${arrow(220, 276, 240, 276, { stroke: "var(--ink)", sw: 1.5, marker: "ink" })}
  ${arrow(420, 276, 440, 276, { stroke: "var(--ink)", sw: 1.5, marker: "ink" })}
  ${arrow(620, 276, 640, 276, { stroke: "var(--ink)", sw: 1.5, marker: "ink" })}
  ${arrow(820, 276, 840, 276, { stroke: "var(--ink)", sw: 1.5, marker: "ink" })}

  <!-- bucket detail under chunk -->
  ${text(240, 402, "bucket", { cls: "small mono", fill: "var(--muted)" })}
  ${pill(300, 386, "1", { fg: "var(--ink)", bg: "var(--surface)" })}
  ${pill(340, 386, "2", { fg: "var(--ink)", bg: "var(--surface)" })}
  ${pill(380, 386, "4", { fg: "var(--ink)", bg: "var(--surface)" })}
  ${text(240, 426, "true count stays inside chunk 0", { cls: "small muted" })}

  <!-- key path -->
  ${rect(40, 462, 1020, 142, { r: 14, fill: "var(--key-soft)", stroke: "var(--key)", sw: 1 })}
  ${text(60, 488, "KEY PATH", { cls: "label", fill: "var(--key)" })}
  ${text(60, 510, "the DEK encrypts bytes. the zone key wraps the DEK.", { cls: "small" })}

  ${ico.key(240, 518, 22, "var(--key)")}
  ${text(270, 534, "DEK", { cls: "mono-sm", fill: "var(--key)", weight: 650 })}
  ${text(270, 552, "one per object", { cls: "small muted" })}

  ${arrow(352, 532, 430, 532, { stroke: "var(--key)", sw: 1.5, marker: "key" })}
  ${text(391, 516, "wraps", { cls: "small mono", fill: "var(--key)", anchor: "middle" })}

  ${ico.key(448, 518, 22, "var(--key)")}
  ${text(478, 534, "zone epoch key", { cls: "mono-sm", fill: "var(--key)", weight: 650 })}
  ${text(478, 552, "K_castle or K_keep", { cls: "small muted" })}

  ${arrow(642, 532, 720, 532, { stroke: "var(--key)", sw: 1.5, marker: "key" })}

  ${ico.lock(738, 518, 22, "var(--key)")}
  ${text(768, 534, "wrappedDek", { cls: "mono-sm", fill: "var(--key)", weight: 650 })}
  ${text(768, 552, "stored in the record", { cls: "small muted" })}

  ${text(60, 584, "The host cannot unwrap the DEK without a member or device key.", { cls: "small muted" })}

  ${text(550, 692, "Order matters: upload the blob, then create the record that references it.", { cls: "small muted", anchor: "middle" })}
  `;
  return svg({
    width,
    height,
    title: "Encryption pipeline: file, chunk, seal, upload, record",
    desc: "A file is split into one-mebibyte chunks and padded to a power-of-two bucket. Each chunk is sealed with XChaCha20-Poly1305 using a random 24-byte nonce and a 16-byte tag. The sealed chunks are uploaded as blobs, then a record references them by CID and carries the object ID, epoch, and wrapped data encryption key. The per-object DEK encrypts bytes; the zone epoch key wraps the DEK, and the host cannot unwrap it without a member or device key.",
    body,
  });
}

/* ------------------------------------------------------------------ */
/* Diagram 3C — chunk anatomy                                          */
/* ------------------------------------------------------------------ */

function encryptionC() {
  const width = 1100;
  const height = 760;
  const body = `
  ${text(40, 42, "FIG. 3C  /  ENCRYPTION", { cls: "label" })}
  ${text(40, 78, "Inside one 1 MiB blob", { cls: "title" })}
  ${text(40, 102, "Fixed-size chunks make every write look the same size on the wire.", { cls: "body muted" })}

  <!-- anatomy bar -->
  ${text(60, 144, "ONE BLOB ON THE WIRE", { cls: "label" })}
  ${text(60, 168, "24 B nonce", { cls: "small mono", fill: "var(--key)" })}
  ${text(146, 168, "1,048,536 B ciphertext", { cls: "small mono", fill: "var(--slate)" })}
  ${text(1040, 168, "16 B tag", { cls: "small mono", fill: "var(--keep)", anchor: "end" })}

  ${rect(60, 180, 86, 80, { r: 8, fill: "var(--key-soft)", stroke: "var(--key)", sw: 1.2 })}
  ${rect(146, 180, 800, 80, { r: 0, fill: "url(#cipherDots)", stroke: "var(--slate)", sw: 1.2 })}
  ${rect(946, 180, 94, 80, { r: 8, fill: "var(--keep-soft)", stroke: "var(--keep)", sw: 1.2 })}

  ${text(103, 224, "nonce", { size: 11, fill: "var(--key)", anchor: "middle" })}
  ${text(546, 224, "sealed bytes", { size: 12, fill: "var(--slate)", anchor: "middle" })}
  ${text(993, 224, "tag", { size: 11, fill: "var(--keep)", anchor: "middle" })}

  ${text(60, 286, "exactly 1,048,576 bytes  /  1 MiB", { cls: "mono-sm", fill: "var(--ink)" })}
  ${text(1040, 286, "every blob is independently authenticated", { cls: "small muted", anchor: "end" })}

  <!-- chunk 0 callout -->
  ${arrow(300, 260, 300, 310, { stroke: "var(--slate)", sw: 1.5, marker: "slate" })}
  ${text(312, 296, "chunk 0", { cls: "small mono", fill: "var(--slate)" })}

  ${rect(60, 310, 480, 190, { r: 14, fill: "var(--surface)", stroke: "var(--key)", sw: 1.4 })}
  ${pill(80, 326, "INSIDE CHUNK 0  /  ENCRYPTED", { fg: "var(--key)", bg: "var(--surface)", stroke: "var(--key)" })}
  ${text(80, 372, "the only place the true size lives", { size: 15, weight: 650 })}

  ${rect(80, 392, 84, 38, { r: 6, fill: "var(--key-soft)", stroke: "var(--key)", sw: 1 })}
  ${text(122, 416, "magic", { size: 10.5, anchor: "middle", cls: "mono", fill: "var(--key)" })}
  ${rect(172, 392, 92, 38, { r: 6, fill: "var(--key-soft)", stroke: "var(--key)", sw: 1 })}
  ${text(218, 416, "true len", { size: 10.5, anchor: "middle", cls: "mono", fill: "var(--key)" })}
  ${rect(272, 392, 92, 38, { r: 6, fill: "var(--key-soft)", stroke: "var(--key)", sw: 1 })}
  ${text(318, 416, "true n", { size: 10.5, anchor: "middle", cls: "mono", fill: "var(--key)" })}
  ${rect(372, 392, 92, 38, { r: 6, fill: "var(--key-soft)", stroke: "var(--key)", sw: 1 })}
  ${text(418, 416, "padded n", { size: 10.5, anchor: "middle", cls: "mono", fill: "var(--key)" })}
  ${rect(472, 392, 52, 38, { r: 6, fill: "var(--key-soft)", stroke: "var(--key)", sw: 1 })}
  ${text(498, 416, "flags", { size: 10.5, anchor: "middle", cls: "mono", fill: "var(--key)" })}

  ${text(80, 458, "24 bytes total, then payload. padding hides the exact length.", { cls: "small muted" })}
  ${text(80, 478, "the host sees the bucket, not the true count.", { cls: "small muted" })}

  <!-- record -->
  ${rect(580, 310, 460, 190, { r: 14, fill: "var(--surface)", stroke: "var(--town)", sw: 1.4 })}
  ${pill(600, 326, "THE RECORD  /  PUBLIC INDEX", { fg: "var(--town)", bg: "var(--surface)", stroke: "var(--town)" })}
  ${text(600, 372, "what the PDS stores beside the blobs", { size: 15, weight: 650 })}
  ${tspan(600, 398, [
    "objectId: 6f2a…",
    "epoch: 7",
    "blobs: [cid0, cid1, cid2, cid3]",
    "wrappedDek: 80 B",
  ], { size: 11.5, family: "ui-monospace, SFMono-Regular, Menlo, monospace", lh: 21 })}
  ${ico.key(600, 470, 16, "var(--key)")}
  ${text(624, 482, "wrapped to the zone epoch key", { cls: "small muted" })}

  <!-- bucket padding -->
  ${text(60, 544, "BUCKET PADDING", { cls: "label" })}
  ${text(60, 568, "true 3", { cls: "small mono" })}
  ${rect(60, 582, 64, 54, { r: 7, fill: "url(#cipherDots)", stroke: "var(--slate)", sw: 1.2 })}
  ${rect(130, 582, 64, 54, { r: 7, fill: "url(#cipherDots)", stroke: "var(--slate)", sw: 1.2 })}
  ${rect(200, 582, 64, 54, { r: 7, fill: "url(#cipherDots)", stroke: "var(--slate)", sw: 1.2 })}
  ${arrow(280, 609, 350, 609, { stroke: "var(--muted)", sw: 1.5, marker: "muted" })}
  ${text(315, 594, "pad to 4", { cls: "small mono", fill: "var(--muted)", anchor: "middle" })}
  ${text(350, 568, "padded 4  /  host sees 4", { cls: "small mono" })}
  ${rect(350, 582, 64, 54, { r: 7, fill: "url(#cipherDots)", stroke: "var(--slate)", sw: 1.2 })}
  ${rect(420, 582, 64, 54, { r: 7, fill: "url(#cipherDots)", stroke: "var(--slate)", sw: 1.2 })}
  ${rect(490, 582, 64, 54, { r: 7, fill: "url(#cipherDots)", stroke: "var(--slate)", sw: 1.2 })}
  ${rect(560, 582, 64, 54, { r: 7, fill: "url(#cipherDots)", stroke: "var(--slate)", sw: 1.2, dash: "4 4" })}
  ${text(592, 614, "dummy", { size: 10.5, fill: "var(--muted)", anchor: "middle", cls: "mono" })}
  ${text(680, 600, "the extra chunk is encrypted under the same DEK; it is not a marker.", { cls: "small muted" })}
  ${text(680, 620, "the true count is inside chunk 0, so the bucket leaks only a range.", { cls: "small muted" })}

  ${rect(60, 672, 980, 44, { r: 10, fill: "var(--slate-soft)", stroke: "var(--hair)", sw: 1 })}
  ${text(76, 690, "AAD", { cls: "mono-sm", fill: "var(--slate)", weight: 650 })}
  ${text(112, 690, "vault  ·  zone  ·  epoch  ·  object  ·  chunk index  ·  padded count  ·  dummy flag  ·  nonce", { cls: "small" })}
  ${text(76, 708, "change any of these and decryption fails.", { cls: "small muted" })}
  `;
  return svg({
    width,
    height,
    title: "Anatomy of one encrypted blob and its index record",
    desc: "Each blob is exactly one mebibyte: a 24-byte nonce, 1,048,536 bytes of ciphertext, and a 16-byte authentication tag. Chunk zero contains a 24-byte encrypted header with a magic value, true plaintext length, true chunk count, padded chunk count, and flags. The public index record stores the object ID, epoch, blob CIDs, and a wrapped data encryption key. The true chunk count is padded to a power-of-two bucket, and dummy chunks are encrypted under the same key. The AAD binds the vault, zone, epoch, object, chunk index, padded count, dummy flag, and nonce.",
    body,
  });
}

/* ------------------------------------------------------------------ */
/* Diagram 4A — permission matrix                                      */
/* ------------------------------------------------------------------ */

function permissionsA() {
  const width = 1100;
  const height = 760;
  const x0 = 40;
  const y0 = 156;
  const widths = [260, 253, 253, 254];
  const heights = [46, 58, 58, 58, 58, 58, 58, 58, 58];
  const headers = ["ROLE  /  KEY", "TOWN  /  PUBLIC", "CASTLE  /  SHARED", "KEEP  /  PRINCIPAL"];
  const headerColors = ["var(--muted)", "var(--town)", "var(--castle)", "var(--keep)"];
  const rows = [
    ["Anyone", "public reader", ["Read", "No", "No"]],
    ["Counterparty", "mousehole grant", ["Read", "One object", "No"]],
    ["Castle member", "member PUK", ["Read", "Read + write", "No"]],
    ["Principal device", "device key", ["Read", "Read + write", "Read + write"]],
    ["Town Publisher", "delegated town.write", ["Write entries", "No", "No"]],
    ["Town Authority", "offline TAK", ["Sign manifest", "No", "No"]],
    ["Recovery quorum", "3 of 5 shares", ["No", "No", "Recover"]],
    ["PDS / Space host", "stores bytes", ["Plaintext", "Ciphertext", "Ciphertext"]],
  ];

  const xAt = (i) => x0 + widths.slice(0, i).reduce((a, b) => a + b, 0);
  let y = y0;
  const rowYs = [y];
  for (const h of heights) {
    y += h;
    rowYs.push(y);
  }

  const cellFill = (zone, value) => {
    if (value === "No") return "transparent";
    if (value === "Ciphertext") return "var(--slate-soft)";
    if (zone === 0) return "var(--town-soft)";
    if (zone === 1) return "var(--castle-soft)";
    return "var(--keep-soft)";
  };
  const cellColor = (zone, value) => {
    if (value === "No") return "var(--faint)";
    if (value === "Ciphertext") return "var(--slate)";
    if (zone === 0) return "var(--town)";
    if (zone === 1) return "var(--castle)";
    return "var(--keep)";
  };

  const body = `
  ${text(40, 42, "FIG. 4A  /  PERMISSIONS", { cls: "label" })}
  ${text(40, 78, "Who can do what, and why", { cls: "title" })}
  ${text(40, 102, "A permission is a key you hold, a signature you can make, or a grant you receive.", { cls: "body muted" })}

  <!-- legend -->
  ${text(40, 138, "LEGEND", { cls: "mono-sm", fill: "var(--muted)" })}
  ${rect(102, 128, 12, 12, { r: 3, fill: "var(--town-soft)", stroke: "var(--town)", sw: 1 })}
  ${text(122, 138, "read or write", { cls: "small muted" })}
  ${rect(222, 128, 12, 12, { r: 3, fill: "var(--slate-soft)", stroke: "var(--slate)", sw: 1 })}
  ${text(242, 138, "ciphertext only", { cls: "small muted" })}
  ${line(360, 134, 374, 134, { stroke: "var(--faint)", sw: 1.5 })}
  ${text(382, 138, "no access", { cls: "small muted" })}

  <!-- table -->
  ${rect(x0, y0, 1020, 510, { r: 12, fill: "var(--surface)", stroke: "var(--hair)", sw: 1 })}

  ${headers.map((h, i) => {
    const x = xAt(i);
    const w = widths[i];
    return `${rect(x + 1, y0 + 1, w - 2, heights[0] - 1, { r: i === 0 ? 11 : 0, fill: "var(--plate)" })}
      ${text(i === 0 ? x + 18 : x + w / 2, y0 + 29, h, { size: 11, weight: 650, fill: headerColors[i], anchor: i === 0 ? "start" : "middle", cls: "mono", letter: "0.08em" })}`;
  }).join("")}
  ${line(x0, y0 + heights[0], x0 + 1020, y0 + heights[0], { stroke: "var(--hair)", sw: 1 })}

  ${rows.map((row, ri) => {
    const top = rowYs[ri + 1];
    const h = heights[ri + 1];
    return `
      ${line(x0, top + h, x0 + 1020, top + h, { stroke: "var(--hair)", sw: 1 })}
      ${text(58, top + 24, row[0], { size: 13, weight: 650 })}
      ${text(58, top + 42, row[1], { cls: "small muted" })}
      ${row[2].map((value, zi) => {
        const x = xAt(zi + 1);
        const w = widths[zi + 1];
        return `${rect(x + 3, top + 4, w - 6, h - 8, { r: 7, fill: cellFill(zi, value), stroke: value === "No" ? "none" : "transparent", sw: 1 })}
          ${text(x + w / 2, top + 33, value === "No" ? "—" : value, { size: 13, weight: value === "No" ? 400 : 600, fill: cellColor(zi, value), anchor: "middle" })}`;
      }).join("")}
    `;
  }).join("")}

  ${line(xAt(1), y0 + heights[0], xAt(1), y0 + 510, { stroke: "var(--hair)", sw: 1 })}
  ${line(xAt(2), y0 + heights[0], xAt(2), y0 + 510, { stroke: "var(--hair)", sw: 1 })}
  ${line(xAt(3), y0 + heights[0], xAt(3), y0 + 510, { stroke: "var(--hair)", sw: 1 })}

  ${text(40, 716, "Read access is a key. Write access is a key plus a signature. Revocation rotates the epoch; it is forward-only.", { cls: "small muted" })}
  ${text(1060, 716, "the PDS row never holds a usable zone key", { cls: "small mono", fill: "var(--slate)", anchor: "end" })}
  `;
  return svg({
    width,
    height,
    title: "Permission matrix mapping roles to Town, Castle, and Keep",
    desc: "Anyone can read Town but not Castle or Keep. A counterparty can read one Castle object through a mousehole grant. A Castle member can read and write Castle but not Keep. A principal device can read and write Castle and Keep. A delegated Town Publisher can write Town entries only. The offline Town Authority signs the manifest only. A three-of-five recovery quorum can recover Keep. The PDS or Space host can read Town plaintext but only ciphertext for Castle and Keep, and never holds a usable zone key.",
    body,
  });
}

/* ------------------------------------------------------------------ */
/* Diagram 4B — keyring                                                */
/* ------------------------------------------------------------------ */

function permissionsB() {
  const width = 1100;
  const height = 780;
  const node = (x, y, w, title, sub, icon, color = "var(--ink)", h = 54) => `
    ${rect(x, y, w, h, { r: 9, fill: "var(--surface)", stroke: color, sw: 1.2 })}
    ${icon(x + 12, y + 16, 20, color)}
    ${text(x + 40, y + 23, title, { size: 12.5, weight: 650 })}
    ${text(x + 40, y + 40, sub, { size: 10.5, fill: "var(--muted)" })}
  `;
  const body = `
  ${text(40, 42, "FIG. 4B  /  PERMISSIONS", { cls: "label" })}
  ${text(40, 78, "The keyring behind the matrix", { cls: "title" })}
  ${text(40, 102, "Each zone opens with a different key. The Castle keyring never reaches the Keep.", { cls: "body muted" })}

  <!-- Town lane -->
  ${rect(40, 136, 1020, 118, { r: 14, fill: "var(--town-soft)", stroke: "var(--town)", sw: 1.2 })}
  ${pill(58, 152, "TOWN", { fg: "var(--town)", bg: "var(--surface)", stroke: "var(--town)" })}
  ${text(58, 198, "verify only", { size: 12, fill: "var(--muted)" })}
  ${text(58, 218, "no shared secret", { size: 11, fill: "var(--muted)" })}

  ${node(180, 154, 148, "TAK (offline)", "signs manifest", ico.key, "var(--town)", 42)}
  ${arrow(328, 175, 368, 175, { stroke: "var(--town)", sw: 1.4, marker: "town" })}
  ${node(368, 154, 178, "manifest + anchor", "pins authority", ico.file, "var(--town)", 42)}
  ${arrow(546, 175, 586, 175, { stroke: "var(--town)", sw: 1.4, marker: "town" })}
  ${node(586, 154, 138, "anyone", "public verify", ico.eye, "var(--town)", 42)}

  ${node(180, 202, 148, "Publisher", "delegated town.write", ico.pen, "var(--town)", 42)}
  ${arrow(328, 223, 368, 223, { stroke: "var(--town)", sw: 1.4, marker: "town" })}
  ${node(368, 202, 178, "entries + head", "signed, hash-chained", ico.file, "var(--town)", 42)}
  ${arrow(546, 223, 586, 223, { stroke: "var(--town)", sw: 1.4, marker: "town" })}
  ${node(586, 202, 138, "anyone", "public verify", ico.eye, "var(--town)", 42)}

  <!-- Castle lane -->
  ${rect(40, 274, 1020, 154, { r: 14, fill: "var(--castle-soft)", stroke: "var(--castle)", sw: 1.2 })}
  ${pill(58, 290, "CASTLE", { fg: "var(--castle)", bg: "var(--surface)", stroke: "var(--castle)" })}
  ${text(58, 338, "member keys", { size: 12, fill: "var(--muted)" })}
  ${text(58, 358, "O(1) object writes", { size: 11, fill: "var(--muted)" })}

  ${node(180, 300, 142, "member device", "unlocks PUK", ico.device, "var(--castle)")}
  ${arrow(322, 327, 350, 327, { stroke: "var(--castle)", sw: 1.4, marker: "castle" })}
  ${node(350, 300, 120, "PUK_m", "per member", ico.key, "var(--castle)")}
  ${arrow(470, 327, 498, 327, { stroke: "var(--castle)", sw: 1.4, marker: "castle" })}
  ${node(498, 300, 154, "K_castle_epoch", "one per epoch", ico.key, "var(--castle)")}
  ${arrow(652, 327, 680, 327, { stroke: "var(--castle)", sw: 1.4, marker: "castle" })}
  ${node(680, 300, 126, "object DEK", "one per object", ico.key, "var(--castle)")}
  ${arrow(806, 327, 834, 327, { stroke: "var(--castle)", sw: 1.4, marker: "castle" })}
  ${node(834, 300, 100, "object", "ciphertext", ico.lock, "var(--castle)")}

  ${node(350, 370, 188, "mousehole grant", "one object to one member", ico.key, "var(--castle)", 42)}
  ${path("M 538 391 L 604 391 L 604 354 L 680 354", { stroke: "var(--castle)", sw: 1.4, dash: "5 5", marker: "castle" })}
  ${text(614, 380, "bypasses the epoch", { cls: "small muted" })}

  <!-- R2 wall -->
  ${line(180, 444, 1000, 444, { stroke: "var(--keep)", sw: 5, opacity: 0.85 })}
  ${rect(478, 432, 44, 24, { r: 5, fill: "var(--plate)", stroke: "var(--keep)", sw: 1.5 })}
  ${text(500, 449, "R2", { size: 11, weight: 650, fill: "var(--keep)", anchor: "middle", cls: "mono" })}
  ${rect(536, 435, 286, 20, { fill: "var(--plate)", stroke: "none" })}
  ${text(540, 449, "no Castle key path into the Keep", { size: 12, fill: "var(--keep)" })}

  <!-- Keep lane -->
  ${rect(40, 462, 1020, 158, { r: 14, fill: "var(--keep-soft)", stroke: "var(--keep)", sw: 1.2 })}
  ${pill(58, 478, "KEEP", { fg: "var(--keep)", bg: "var(--surface)", stroke: "var(--keep)" })}
  ${text(58, 526, "principal only", { size: 12, fill: "var(--muted)" })}
  ${text(58, 546, "independent chain", { size: 11, fill: "var(--muted)" })}

  ${node(180, 488, 148, "principal device", "unlocks epoch", ico.device, "var(--keep)")}
  ${arrow(328, 515, 356, 515, { stroke: "var(--keep)", sw: 1.4, marker: "keep" })}
  ${node(356, 488, 148, "K_keep_epoch", "one per epoch", ico.key, "var(--keep)")}
  ${arrow(504, 515, 532, 515, { stroke: "var(--keep)", sw: 1.4, marker: "keep" })}
  ${node(532, 488, 126, "object DEK", "one per object", ico.key, "var(--keep)")}
  ${arrow(658, 515, 686, 515, { stroke: "var(--keep)", sw: 1.4, marker: "keep" })}
  ${node(686, 488, 104, "object", "ciphertext", ico.lock, "var(--keep)")}

  ${node(356, 558, 148, "3-of-5 shares", "recovery quorum", ico.key, "var(--key)", 42)}
  ${arrow(504, 579, 532, 579, { stroke: "var(--key)", sw: 1.4, marker: "key" })}
  ${node(532, 558, 104, "K_root", "seed", ico.key, "var(--key)", 42)}
  ${arrow(636, 579, 664, 579, { stroke: "var(--key)", sw: 1.4, marker: "key" })}
  ${node(664, 558, 136, "pk_recovery", "XWing public key", ico.key, "var(--key)", 42)}
  ${path("M 800 579 L 830 579 L 830 542", { stroke: "var(--key)", sw: 1.4, dash: "5 5", marker: "key" })}
  ${text(842, 566, "opens the Keep epoch", { cls: "small muted" })}

  <!-- revocation -->
  ${rect(40, 644, 1020, 66, { r: 12, fill: "var(--slate-soft)", stroke: "var(--hair)", sw: 1 })}
  ${text(58, 670, "REVOCATION", { cls: "label" })}
  ${text(58, 692, "Rotate the zone epoch. New objects use the new key. Objects already decrypted stay decrypted: revocation is forward-only.", { cls: "small muted" })}
  ${text(1040, 670, "castle: O(N) re-wraps", { cls: "small mono", fill: "var(--castle)", anchor: "end" })}
  ${text(1040, 688, "keep: device + recovery only", { cls: "small mono", fill: "var(--keep)", anchor: "end" })}
  `;
  return svg({
    width,
    height,
    title: "Keyring: which keys unlock Town, Castle, and Keep",
    desc: "Town is verified with public keys: the offline TAK signs the manifest and the delegated Publisher signs entries and the head. Castle opens with a member device key, then the member per-user key, then the Castle epoch key, which wraps per-object data encryption keys; a mousehole grant can wrap one object key directly to one member. A wall separates Castle from Keep. Keep opens with a principal device key or a three-of-five recovery quorum, then the Keep epoch key, then per-object keys. Revocation rotates the epoch and is forward-only.",
    body,
  });
}

/* ------------------------------------------------------------------ */
/* Diagram 4C — whole Castle, mousehole, Keep                           */
/* ------------------------------------------------------------------ */

function permissionsC() {
  const width = 1100;
  const height = 760;
  const body = `
  ${text(40, 42, "FIG. 4C  /  PERMISSIONS", { cls: "label" })}
  ${text(40, 78, "Grants: whole Castle, mousehole, Keep", { cls: "title" })}
  ${text(40, 102, "R1 lets you open one object without opening the Castle. R2 keeps the Keep out of reach.", { cls: "body muted" })}

  <!-- Castle -->
  ${rect(40, 138, 620, 430, { r: 18, fill: "var(--castle-soft)", stroke: "var(--castle)", sw: 2 })}
  ${pill(60, 154, "CASTLE  /  SHARED", { fg: "var(--castle)", bg: "var(--surface)", stroke: "var(--castle)" })}
  ${text(60, 204, "Shared by default", { size: 22, weight: 650 })}
  ${text(60, 228, "Every object has its own DEK. The Castle epoch key wraps it once.", { cls: "small muted" })}

  <!-- members -->
  ${ico.person(86, 254, 22, "var(--castle)")}
  ${text(86, 294, "member A", { cls: "small mono", fill: "var(--castle)" })}
  ${text(86, 312, "PUK_A", { size: 10, cls: "mono", fill: "var(--muted)" })}
  ${ico.person(286, 254, 22, "var(--castle)")}
  ${text(286, 294, "member B", { cls: "small mono", fill: "var(--castle)" })}
  ${text(286, 312, "PUK_B", { size: 10, cls: "mono", fill: "var(--muted)" })}
  ${ico.person(486, 254, 22, "var(--castle)")}
  ${text(486, 294, "member C", { cls: "small mono", fill: "var(--castle)" })}
  ${text(486, 312, "PUK_C", { size: 10, cls: "mono", fill: "var(--muted)" })}

  <!-- object A -->
  ${rect(70, 326, 256, 112, { r: 12, fill: "var(--surface)", stroke: "var(--castle)", sw: 1.4 })}
  ${pill(84, 340, "WHOLE CASTLE", { fg: "var(--castle)", bg: "var(--surface)", stroke: "var(--castle)" })}
  ${text(84, 386, "Object A", { size: 15, weight: 650 })}
  ${text(84, 408, "readable by A, B, C", { cls: "small muted" })}
  ${text(84, 426, "one wrap, O(1) write", { cls: "small mono", fill: "var(--castle)" })}

  <!-- object B -->
  ${rect(374, 326, 256, 112, { r: 12, fill: "var(--surface)", stroke: "var(--castle)", sw: 1.4, dash: "6 4" })}
  ${pill(388, 340, "MOUSEHOLE", { fg: "var(--castle)", bg: "var(--surface)", stroke: "var(--castle)" })}
  ${text(388, 386, "Object B", { size: 15, weight: 650 })}
  ${text(388, 408, "readable by B only", { cls: "small muted" })}
  ${text(388, 426, "one grant record", { cls: "small mono", fill: "var(--castle)" })}

  <!-- key boxes -->
  ${rect(70, 466, 256, 58, { r: 9, fill: "var(--surface)", stroke: "var(--castle)", sw: 1.2 })}
  ${ico.key(84, 484, 20, "var(--castle)")}
  ${text(112, 492, "K_castle_epoch", { cls: "mono-sm", weight: 650 })}
  ${text(112, 510, "wraps Object A for all members", { cls: "small muted" })}
  ${arrow(198, 466, 198, 438, { stroke: "var(--castle)", sw: 1.4, marker: "castle" })}

  ${rect(374, 466, 256, 58, { r: 9, fill: "var(--surface)", stroke: "var(--castle)", sw: 1.2, dash: "5 4" })}
  ${ico.key(388, 484, 20, "var(--castle)")}
  ${text(416, 492, "grant → PUK_B", { cls: "mono-sm", weight: 650 })}
  ${text(416, 510, "wraps Object B for member B", { cls: "small muted" })}
  ${arrow(502, 466, 502, 438, { stroke: "var(--castle)", sw: 1.4, marker: "castle" })}

  <!-- R2 wall -->
  ${line(668, 158, 668, 548, { stroke: "var(--keep)", sw: 5, opacity: 0.9 })}
  ${rect(652, 338, 32, 32, { r: 5, fill: "var(--plate)", stroke: "var(--keep)", sw: 1.5 })}
  ${text(668, 358, "R2", { size: 10, weight: 650, fill: "var(--keep)", anchor: "middle", cls: "mono" })}
  ${rect(640, 380, 56, 22, { r: 11, fill: "var(--plate)", stroke: "var(--keep)", sw: 1 })}
  ${text(668, 395, "no path", { size: 9.5, fill: "var(--keep)", anchor: "middle", cls: "mono" })}

  <!-- Keep -->
  ${rect(700, 138, 360, 430, { r: 18, fill: "var(--keep-soft)", stroke: "var(--keep)", sw: 2 })}
  ${pill(720, 154, "KEEP  /  PRINCIPAL ONLY", { fg: "var(--keep)", bg: "var(--surface)", stroke: "var(--keep)" })}
  ${text(720, 204, "Principal only", { size: 22, weight: 650 })}
  ${text(720, 228, "No Castle member, device, or epoch key appears here.", { cls: "small muted" })}

  <!-- keep path -->
  ${rect(720, 250, 320, 54, { r: 9, fill: "var(--surface)", stroke: "var(--keep)", sw: 1.2 })}
  ${ico.device(734, 267, 20, "var(--keep)")}
  ${text(762, 274, "principal device", { size: 12.5, weight: 650 })}
  ${text(762, 292, "unlocks K_keep_epoch", { size: 10.5, fill: "var(--muted)" })}
  ${arrow(880, 304, 880, 330, { stroke: "var(--keep)", sw: 1.4, marker: "keep" })}

  ${rect(720, 330, 320, 54, { r: 9, fill: "var(--surface)", stroke: "var(--keep)", sw: 1.2 })}
  ${ico.key(734, 347, 20, "var(--keep)")}
  ${text(762, 354, "K_keep_epoch", { cls: "mono-sm", weight: 650 })}
  ${text(762, 372, "wraps Object C", { size: 10.5, fill: "var(--muted)" })}
  ${arrow(880, 384, 880, 410, { stroke: "var(--keep)", sw: 1.4, marker: "keep" })}

  ${rect(720, 410, 320, 74, { r: 9, fill: "var(--surface)", stroke: "var(--keep)", sw: 1.4 })}
  ${ico.lock(734, 430, 22, "var(--keep)")}
  ${text(764, 442, "Object C", { size: 14, weight: 650 })}
  ${text(764, 462, "readable by principal devices only", { cls: "small muted" })}

  ${rect(720, 504, 320, 46, { r: 9, fill: "var(--surface)", stroke: "var(--key)", sw: 1.2, dash: "5 4" })}
  ${ico.key(734, 516, 20, "var(--key)")}
  ${text(762, 524, "3-of-5 shares → pk_recovery", { cls: "mono-sm", weight: 650 })}
  ${text(762, 541, "disaster recovery only", { size: 10.5, fill: "var(--muted)" })}
  ${path("M 1040 527 L 1052 527 L 1052 357 L 1040 357", { stroke: "var(--key)", sw: 1.3, dash: "4 4", marker: "key" })}

  <!-- revocation -->
  ${rect(40, 596, 1020, 64, { r: 12, fill: "var(--slate-soft)", stroke: "var(--hair)", sw: 1 })}
  ${text(58, 622, "REVOKE A CASTLE MEMBER", { cls: "label" })}
  ${text(58, 644, "Rotate K_castle_epoch. New objects use the new key. Objects already decrypted stay decrypted.", { cls: "small muted" })}
  ${text(1040, 622, "forward-only", { cls: "small mono", fill: "var(--castle)", anchor: "end" })}
  ${text(1040, 640, "Keep is unaffected", { cls: "small mono", fill: "var(--keep)", anchor: "end" })}

  ${text(550, 700, "R1 porosity is a grant, not a new zone. R2 independence is the absence of a key path.", { cls: "small muted", anchor: "middle" })}
  `;
  return svg({
    width,
    height,
    title: "Castle grants: whole Castle, mousehole, and Keep independence",
    desc: "Inside the Castle, Object A is readable by all members because its data encryption key is wrapped under the Castle epoch key. Object B is a mousehole: its key is wrapped only to member B through a grant record, so members A and C cannot read it. A wall separates the Castle from the Keep. The Keep object is protected by the Keep epoch key, unlocked by a principal device or a three-of-five recovery quorum; no Castle key path exists. Revoking a Castle member rotates the Castle epoch and is forward-only.",
    body,
  });
}

/* ------------------------------------------------------------------ */
/* Output                                                              */
/* ------------------------------------------------------------------ */

const diagrams = {
  "zones-a.svg": zonesA,
  "zones-b.svg": zonesB,
  "zones-c.svg": zonesC,
  "atproto-a.svg": atprotoA,
  "atproto-b.svg": atprotoB,
  "atproto-c.svg": atprotoC,
  "encryption-a.svg": encryptionA,
  "encryption-b.svg": encryptionB,
  "encryption-c.svg": encryptionC,
  "permissions-a.svg": permissionsA,
  "permissions-b.svg": permissionsB,
  "permissions-c.svg": permissionsC,
};

mkdirSync(HERE, { recursive: true });
for (const [name, fn] of Object.entries(diagrams)) {
  const output = fn().replace(/[ \t]+$/gm, "");
  writeFileSync(join(HERE, name), output);
  console.log(`wrote ${name}`);
}
