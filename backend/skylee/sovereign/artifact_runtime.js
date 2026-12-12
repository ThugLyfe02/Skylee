/* Skylee's fixed arithmetic runtime. This file is hashed in every artifact CSP. */
"use strict";
(function () {
  const encoder = new TextEncoder();
  function finite(x) { if (typeof x !== "number" || !Number.isFinite(x) || Math.abs(x) > 1e15) throw Error("Numeric bound exceeded"); return x; }
  function expression(t, values) {
    if (t.op === "number") return finite(t.value);
    if (t.op === "name") return finite(values[t.name]);
    const a = t.args.map(x => expression(x, values));
    let r;
    switch (t.op) {
      case "add": r = a[0] + a[1]; break; case "sub": r = a[0] - a[1]; break;
      case "mul": r = a[0] * a[1]; break; case "div": r = a[0] / a[1]; break;
      case "pow": r = a[0] ** a[1]; break; case "neg": r = -a[0]; break;
      case "pos": r = a[0]; break; case "abs": r = Math.abs(a[0]); break;
      case "min": r = Math.min(...a); break; case "max": r = Math.max(...a); break;
      default: throw Error("Unknown arithmetic operation");
    }
    return finite(r);
  }
  function calculate(spec, supplied) {
    const values = Object.create(null), inputs = Object.create(null);
    if (Object.keys(supplied).some(k => !spec.inputs.some(x => x.name === k))) throw Error("Unknown input");
    for (const x of spec.inputs) {
      const v = finite(Object.hasOwn(supplied, x.name) ? supplied[x.name] : x.initial);
      if (v < x.minimum || v > x.maximum) throw Error("Input outside approved interval: " + x.name);
      inputs[x.name] = values[x.name] = v;
    }
    const outputs = Object.create(null);
    for (const x of spec.outputs) outputs[x.name] = values[x.name] = expression(x.tree, values);
    return {inputs, outputs};
  }
  function rng(seed) { let state = seed >>> 0; if (!state) throw Error("Seed cannot be zero"); return () => { state ^= state << 13; state ^= state >>> 17; state ^= state << 5; return ((state >>> 0) + 0.5) / 4294967296; }; }
  function simulate(spec, supplied) {
    supplied = calculate(spec, supplied).inputs;
    const count = spec.simulation_samples;
    if (!Number.isInteger(count) || count < 100 || count > 5000) throw Error("Simulation size outside bound");
    const random = rng(spec.random_seed), samples = Object.fromEntries(spec.outputs.map(x => [x.name, []]));
    for (let i = 0; i < count; i++) {
      const values = {...supplied};
      for (const x of spec.inputs) {
        if (x.distribution === "uniform") values[x.name] = x.minimum + (x.maximum - x.minimum) * random();
        if (x.distribution === "clipped_normal") values[x.name] = Math.max(x.minimum, Math.min(x.maximum, supplied[x.name] + x.standard_deviation * Math.sqrt(-2 * Math.log(random())) * Math.cos(2 * Math.PI * random())));
      }
      const out = calculate(spec, values).outputs;
      for (const x of spec.outputs) samples[x.name].push(out[x.name]);
    }
    return Object.fromEntries(Object.entries(samples).map(([key, array]) => {
      array.sort((a, b) => a - b);
      const q = p => { const index = (array.length - 1) * p, i = Math.floor(index); return array[i] + (array[Math.ceil(index)] - array[i]) * (index - i); };
      return [key, {minimum: array[0], maximum: array.at(-1), median: q(0.5), p05: q(0.05), p95: q(0.95), samples: array}];
    }));
  }
  function table(spec, result) {
    return [["Kind", "Name", "Value", "Unit", "Formula / assumption"],
      ...spec.inputs.map(x => ["Input", x.label, result.inputs[x.name], x.unit, x.assumption]),
      ...spec.outputs.map(x => ["Output", x.label, result.outputs[x.name], x.unit, x.expression]),
      ...spec.assumptions.map(x => ["Assumption", x, "", "", ""])];
  }
  function xml(x) { const text = String(x); for (const c of text) { const n = c.codePointAt(0); if (!(n === 9 || n === 10 || n === 13 || n >= 32 && n <= 0xd7ff || n >= 0xe000 && n <= 0xfffd || n >= 0x10000 && n <= 0x10ffff)) throw Error("Invalid XML character"); } return text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&apos;"); }
  function crc32(bytes) { let crc = 0xffffffff; for (const b of bytes) { crc ^= b; for (let i = 0; i < 8; i++) crc = crc >>> 1 ^ (crc & 1 ? 0xedb88320 : 0); } return (crc ^ 0xffffffff) >>> 0; }
  function zip(entries) {
    const local = [], central = []; let offset = 0;
    const u16 = (d, p, n) => d.setUint16(p, n, true), u32 = (d, p, n) => d.setUint32(p, n, true);
    for (const [name, content] of Object.entries(entries)) {
      const n = encoder.encode(name), bytes = encoder.encode(content), crc = crc32(bytes);
      const h = new Uint8Array(30 + n.length), d = new DataView(h.buffer);
      u32(d, 0, 0x04034b50); u16(d, 4, 20); u16(d, 6, 0x800); u16(d, 12, 33); u32(d, 14, crc); u32(d, 18, bytes.length); u32(d, 22, bytes.length); u16(d, 26, n.length); h.set(n, 30);
      local.push(h, bytes);
      const c = new Uint8Array(46 + n.length), v = new DataView(c.buffer);
      u32(v, 0, 0x02014b50); u16(v, 4, 20); u16(v, 6, 20); u16(v, 8, 0x800); u16(v, 14, 33); u32(v, 16, crc); u32(v, 20, bytes.length); u32(v, 24, bytes.length); u16(v, 28, n.length); u32(v, 42, offset); c.set(n, 46); central.push(c);
      offset += h.length + bytes.length;
    }
    const size = central.reduce((n, c) => n + c.length, 0), end = new Uint8Array(22), d = new DataView(end.buffer);
    u32(d, 0, 0x06054b50); u16(d, 8, central.length); u16(d, 10, central.length); u32(d, 12, size); u32(d, 16, offset);
    const output = new Uint8Array(offset + size + end.length); let cursor = 0;
    for (const part of [...local, ...central, end]) { output.set(part, cursor); cursor += part.length; }
    return output;
  }
  function office(kind, data, title) {
    const rel = 'http://schemas.openxmlformats.org/package/2006/relationships', docRel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships', ct = 'http://schemas.openxmlformats.org/package/2006/content-types';
    if (kind === "xlsx") return zip({
      "[Content_Types].xml": `<Types xmlns="${ct}"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>`,
      "_rels/.rels": `<Relationships xmlns="${rel}"><Relationship Id="rId1" Type="${docRel}/officeDocument" Target="xl/workbook.xml"/></Relationships>`,
      "xl/workbook.xml": `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="${docRel}"><sheets><sheet name="Scenario" sheetId="1" r:id="rId1"/></sheets></workbook>`,
      "xl/_rels/workbook.xml.rels": `<Relationships xmlns="${rel}"><Relationship Id="rId1" Type="${docRel}/worksheet" Target="worksheets/sheet1.xml"/></Relationships>`,
      "xl/worksheets/sheet1.xml": '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>' + data.map((row, i) => `<row r="${i + 1}">` + row.map((v, j) => `<c r="${String.fromCharCode(65 + j)}${i + 1}"` + (typeof v === "number" ? `><v>${finite(v)}</v></c>` : ` t="inlineStr"><is><t xml:space="preserve">${xml(v)}</t></is></c>`)).join("") + '</row>').join("") + '</sheetData></worksheet>'
    });
    const paragraphs = [title, ...data.map(x => x.join(" | ")), "Conditional on the declared model and assumptions; not a certificate of real-world truth."];
    return zip({
      "[Content_Types].xml": `<Types xmlns="${ct}"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`,
      "_rels/.rels": `<Relationships xmlns="${rel}"><Relationship Id="rId1" Type="${docRel}/officeDocument" Target="word/document.xml"/></Relationships>`,
      "word/document.xml": '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>' + paragraphs.map(p => '<w:p><w:r><w:t xml:space="preserve">' + xml(p) + '</w:t></w:r></w:p>').join("") + '<w:sectPr/></w:body></w:document>'
    });
  }
  function csv(data) { return data.map(row => row.map(v => { let s = String(v); if (typeof v === "string" && /^[\s]*[=+@\-\t\r]/.test(s)) s = "'" + s; return '"' + s.replaceAll('"', '""') + '"'; }).join(",")).join("\r\n") + "\r\n"; }
  function python(spec, values) {
    const packed = bytesBase64(encoder.encode(JSON.stringify({spec, values})));
    return `"""Skylee offline arithmetic replay. Optional argument: a JSON input-values file."""
import base64, json, math, sys
def finite(x):
    if type(x) not in (int,float) or not math.isfinite(x) or abs(x)>1e15: raise ValueError('Numeric bound exceeded')
    return float(x)
def expression(t, values):
    op=t['op']
    if op=='number': return finite(t['value'])
    if op=='name': return finite(values[t['name']])
    a=[expression(x,values) for x in t['args']]
    if op=='add': r=a[0]+a[1]
    elif op=='sub': r=a[0]-a[1]
    elif op=='mul': r=a[0]*a[1]
    elif op=='div': r=a[0]/a[1]
    elif op=='pow': r=a[0]**int(a[1])
    elif op=='neg': r=-a[0]
    elif op=='pos': r=a[0]
    elif op=='abs': r=abs(a[0])
    elif op=='min': r=min(a)
    elif op=='max': r=max(a)
    else: raise ValueError('Unknown arithmetic operation')
    return finite(r)
DATA=json.loads(base64.b64decode('${packed}'))
if __name__=='__main__':
    s=DATA['spec']; supplied=json.load(open(sys.argv[1],encoding='utf-8')) if len(sys.argv)>1 else DATA['values']
    if not set(supplied)<={x['name'] for x in s['inputs']}: raise ValueError('Unknown input')
    values={}
    for x in s['inputs']:
        v=finite(supplied.get(x['name'],x['initial']))
        if not x['minimum']<=v<=x['maximum']: raise ValueError('Input outside approved interval')
        values[x['name']]=v
    inputs=dict(values); outputs={}
    for x in s['outputs']: outputs[x['name']]=values[x['name']]=expression(x['tree'],values)
    print(json.dumps({'inputs':inputs,'outputs':outputs},indent=2,allow_nan=False))
`;
  }
  function bytesBase64(bytes) { let out = ""; for (let i = 0; i < bytes.length; i += 8192) out += String.fromCharCode(...bytes.subarray(i, i + 8192)); return btoa(out); }
  const api = {expression, calculate, rng, simulate, table, zip, office, csv, python};
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  if (typeof document === "undefined") return;
  const spec = JSON.parse(document.getElementById("skylee-spec").textContent), values = {...spec.initial_values};
  const el = (tag, text, parent) => { const x = document.createElement(tag); if (text !== undefined) x.textContent = text; if (parent) parent.appendChild(x); return x; };
  const outputs = {}, plots = {}, fields = {};
  const format = n => new Intl.NumberFormat(undefined, {maximumSignificantDigits: 9}).format(n);
  document.getElementById("title").textContent = spec.title;
  for (const x of spec.assumptions) el("li", x, document.getElementById("assumptions"));
  document.getElementById("model").textContent = JSON.stringify({formulas: spec.outputs.map(x => ({name: x.name, expression: x.expression, unit: x.unit})), sources: spec.source_bindings, interpretation: spec.interpretation}, null, 2);
  function render() {
    try {
      const result = calculate(spec, values); document.getElementById("error").textContent = "";
      for (const x of spec.outputs) outputs[x.name].textContent = format(result.outputs[x.name]) + " " + x.unit;
      for (const x of spec.inputs) { fields[x.name].range.value = String(values[x.name]); fields[x.name].number.value = String(values[x.name]); }
      for (const plot of Object.values(plots)) plot.replaceChildren();
      document.getElementById("simulation-note").textContent = "Simulation samples independent declared distributions; fixed inputs use current slider values. Clipped normal values accumulate at the interval boundaries.";
    } catch (error) { document.getElementById("error").textContent = error.message; }
  }
  for (const x of spec.inputs) {
    const host = document.getElementById("inputs"), label = el("label", x.label + " · " + x.unit, host), range = el("input", undefined, host), number = el("input", undefined, host);
    range.type = "range"; range.min = String(x.minimum); range.max = String(x.maximum); range.step = String((x.maximum - x.minimum) / 200); range.id = "slider-" + x.name; label.htmlFor = range.id;
    number.type = "number"; number.min = String(x.minimum); number.max = String(x.maximum); number.step = "any"; number.setAttribute("aria-label", x.label + " numeric value");
    const note = el("p", x.assumption + " [" + x.distribution + "]", host); note.className = "muted";
    range.addEventListener("input", () => { values[x.name] = Number(range.value); render(); });
    number.addEventListener("change", () => { const v = Number(number.value); if (Number.isFinite(v) && v >= x.minimum && v <= x.maximum && number.value !== "") { values[x.name] = v; render(); } else { document.getElementById("error").textContent = "Enter a value inside the approved interval."; } });
    fields[x.name] = {range, number};
  }
  for (const x of spec.outputs) {
    const host = document.getElementById("outputs"); el("h2", x.label, host); outputs[x.name] = el("output", "", host);
    plots[x.name] = el("div", "", host);
  }
  document.getElementById("simulate").addEventListener("click", () => {
    try {
      const result = simulate(spec, values);
      for (const x of spec.outputs) {
        const data = result[x.name], host = plots[x.name]; host.replaceChildren();
        el("p", "5th / median / 95th percentile: " + [data.p05, data.median, data.p95].map(format).join(" / "), host);
        const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg"); svg.setAttribute("viewBox", "0 0 400 150"); svg.setAttribute("role", "img"); svg.setAttribute("aria-label", "Declared scenario histogram for " + x.label); host.appendChild(svg);
        const bins = Array(24).fill(0), width = data.maximum - data.minimum;
        for (const value of data.samples) bins[width === 0 ? 12 : Math.min(23, Math.floor((value - data.minimum) / width * 24))]++;
        const peak = Math.max(...bins);
        bins.forEach((n, i) => { const rect = document.createElementNS(svg.namespaceURI, "rect"); rect.setAttribute("x", String(4 + i * 16.3)); rect.setAttribute("y", String(145 - 135 * n / peak)); rect.setAttribute("width", "14"); rect.setAttribute("height", String(135 * n / peak)); rect.setAttribute("fill", "#63dbc4"); svg.appendChild(rect); });
      }
      document.getElementById("simulation-note").textContent = spec.simulation_samples + " seeded scenarios. Quantiles describe the declared distribution; they are not measured forecast accuracy.";
    } catch (error) { document.getElementById("error").textContent = error.message; }
  });
  function download(name, content, type) { const url = URL.createObjectURL(new Blob([content], {type})), a = el("a"); a.href = url; a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(url), 2000); }
  for (const kind of ["json", "csv", "xlsx", "docx", "py"]) {
    const button = el("button", "." + kind, document.getElementById("exports"));
    button.addEventListener("click", () => {
      try {
        const result = calculate(spec, values), rows = table(spec, result);
        const data = kind === "json" ? JSON.stringify({spec, scenario: result}, null, 2) : kind === "csv" ? csv(rows) : kind === "py" ? python(spec, values) : office(kind, rows, spec.title);
        download("skylee-scenario." + kind, data, "application/octet-stream");
      } catch (error) { document.getElementById("error").textContent = error.message; }
    });
  }
  render();
})();
