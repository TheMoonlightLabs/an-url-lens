const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
};

const DEFAULT_PORTS = {
  "http:": "80",
  "https:": "443",
  "ws:": "80",
  "wss:": "443",
  "ftp:": "21"
};

const TRACKER_KEYS = new Set([
  "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id",
  "fbclid", "gclid", "dclid", "msclkid", "mc_cid", "mc_eid", "yclid", "_hsenc", "_hsmi", "igshid", "ref", "ref_src"
]);

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...SECURITY_HEADERS
    }
  });
}

function encodeRFC3986(str) {
  return encodeURIComponent(str).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}

function parseRawQuery(search) {
  if (!search || search === "?") return [];
  const raw = search.startsWith("?") ? search.slice(1) : search;
  if (!raw) return [];
  return raw.split("&").map((pair, idx) => {
    const eq = pair.indexOf("=");
    const rawKey = eq === -1 ? pair : pair.slice(0, eq);
    const rawVal = eq === -1 ? "" : pair.slice(eq + 1);
    let key = rawKey;
    let val = rawVal;
    let decodeError = false;
    try {
      key = decodeURIComponent(rawKey.replace(/\+/g, " "));
      val = decodeURIComponent(rawVal.replace(/\+/g, " "));
    } catch {
      decodeError = true;
    }
    return {
      index: idx,
      rawKey,
      rawVal,
      key,
      val,
      hasPlus: rawKey.includes("+") || rawVal.includes("+"),
      isTracker: TRACKER_KEYS.has(key.toLowerCase()),
      decodeError
    };
  });
}

function inspectUrl(input, options = {}) {
  const raw = String(input || "").trim();
  if (!raw) {
    return { ok: false, error: "Please enter a URL to inspect." };
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch (err) {
    return { ok: false, error: "Invalid URL: " + (err && err.message ? err.message : "could not parse") };
  }

  const rawParams = parseRawQuery(parsed.search);
  const keyCounts = {};
  for (const p of rawParams) {
    keyCounts[p.key] = (keyCounts[p.key] || 0) + 1;
  }

  const warnings = [];
  if (parsed.username || parsed.password) {
    warnings.push({ level: "high", message: "URL contains embedded credentials (username/password), which can leak in logs and Referer headers." });
  }
  if (parsed.protocol === "http:") {
    warnings.push({ level: "warn", message: "Insecure http: scheme detected; prefer https: in production." });
  }
  const defaultPort = DEFAULT_PORTS[parsed.protocol] || "";
  if (parsed.port && parsed.port === defaultPort) {
    warnings.push({ level: "info", message: "Explicit default port :" + parsed.port + " can be omitted." });
  }
  const dupKeys = Object.entries(keyCounts).filter(([, c]) => c > 1).map(([k]) => k);
  if (dupKeys.length > 0) {
    warnings.push({ level: "warn", message: "Duplicate query parameter keys detected: " + dupKeys.join(", ") + ". Backends may interpret these differently." });
  }
  const trackerCount = rawParams.filter((p) => p.isTracker).length;
  if (trackerCount > 0) {
    warnings.push({ level: "info", message: trackerCount + " tracking parameter(s) found (e.g. utm_*, fbclid, gclid)." });
  }
  if (rawParams.some((p) => p.decodeError)) {
    warnings.push({ level: "high", message: "Malformed percent-encoding detected in query string." });
  }
  if (raw.includes("/../") || raw.includes("/./")) {
    warnings.push({ level: "info", message: "Dot-segments were resolved during WHATWG URL normalization." });
  }

  const canon = new URL(parsed.href);
  if (options.stripDefaultPort !== false && canon.port && canon.port === defaultPort) {
    canon.port = "";
  }
  if (options.stripFragment) {
    canon.hash = "";
  }

  let filteredParams = rawParams.slice();
  if (options.stripTrackers !== false) {
    filteredParams = filteredParams.filter((p) => !p.isTracker);
  }
  if (options.sortParams !== false) {
    filteredParams.sort((a, b) => {
      const k = a.key.localeCompare(b.key);
      return k !== 0 ? k : a.val.localeCompare(b.val);
    });
  }

  const newSearch = filteredParams.length
    ? "?" + filteredParams.map((p) => encodeRFC3986(p.key) + "=" + encodeRFC3986(p.val)).join("&")
    : "";
  canon.search = newSearch;

  const canonicalUrl = canon.href;
  const bytesSaved = raw.length - canonicalUrl.length;

  return {
    ok: true,
    input: raw,
    normalized: parsed.href,
    canonical: canonicalUrl,
    bytesSaved,
    components: {
      protocol: parsed.protocol,
      username: parsed.username,
      password: parsed.password ? "***" : "",
      hostname: parsed.hostname,
      port: parsed.port || (defaultPort ? defaultPort + " (default)" : ""),
      origin: parsed.origin,
      pathname: parsed.pathname,
      search: parsed.search,
      hash: parsed.hash
    },
    params: rawParams.map((p) => ({
      key: p.key,
      val: p.val,
      rawKey: p.rawKey,
      rawVal: p.rawVal,
      duplicate: keyCounts[p.key] > 1,
      isTracker: p.isTracker,
      hasPlus: p.hasPlus,
      decodeError: p.decodeError
    })),
    encodings: {
      encodeURI: encodeURI(raw),
      encodeURIComponent: encodeURIComponent(raw),
      rfc3986: encodeRFC3986(raw)
    },
    warnings
  };
}

function diffUrls(inputA, inputB) {
  const rawA = String(inputA || "").trim();
  const rawB = String(inputB || "").trim();
  if (!rawA || !rawB) {
    return { ok: false, error: "Both URL A and URL B are required for diffing." };
  }
  let a, b;
  try {
    a = new URL(rawA);
  } catch (err) {
    return { ok: false, error: "Invalid URL A: " + err.message };
  }
  try {
    b = new URL(rawB);
  } catch (err) {
    return { ok: false, error: "Invalid URL B: " + err.message };
  }

  const fields = ["protocol", "hostname", "port", "pathname", "hash"];
  const componentDiff = fields.map((field) => ({
    field,
    a: a[field] || "",
    b: b[field] || "",
    status: a[field] === b[field] ? "same" : "changed"
  }));

  const paramsA = parseRawQuery(a.search);
  const paramsB = parseRawQuery(b.search);
  const mapA = new Map();
  const mapB = new Map();
  for (const p of paramsA) {
    if (!mapA.has(p.key)) mapA.set(p.key, []);
    mapA.get(p.key).push(p.val);
  }
  for (const p of paramsB) {
    if (!mapB.has(p.key)) mapB.set(p.key, []);
    mapB.get(p.key).push(p.val);
  }

  const allKeys = Array.from(new Set([...mapA.keys(), ...mapB.keys()])).sort();
  const queryDiff = allKeys.map((key) => {
    const valA = mapA.has(key) ? mapA.get(key).join(", ") : null;
    const valB = mapB.has(key) ? mapB.get(key).join(", ") : null;
    let status = "same";
    if (valA === null) status = "added";
    else if (valB === null) status = "removed";
    else if (valA !== valB) status = "changed";
    return { key, a: valA, b: valB, status };
  });

  const changedComponents = componentDiff.filter((c) => c.status !== "same").length;
  const changedParams = queryDiff.filter((q) => q.status !== "same").length;

  return {
    ok: true,
    identical: a.href === b.href,
    summary: {
      changedComponents,
      changedParams,
      totalParams: queryDiff.length
    },
    componentDiff,
    queryDiff
  };
}

const HTML = `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>URL Lens — WHATWG URL Parser, Canonicalizer & Diff</title>
<style>
  :root {
    --bg: #0b0f17;
    --surface: #121826;
    --surface-2: #1a2234;
    --border: #263147;
    --text: #e6edf7;
    --muted: #8ea0bc;
    --accent: #38bdf8;
    --accent-2: #818cf8;
    --good: #34d399;
    --warn: #fbbf24;
    --bad: #f87171;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  }
  [data-theme="light"] {
    --bg: #f4f7fb;
    --surface: #ffffff;
    --surface-2: #eef2f8;
    --border: #d5deeb;
    --text: #0f172a;
    --muted: #475569;
    --accent: #0284c7;
    --accent-2: #4f46e5;
    --good: #059669;
    --warn: #d97706;
    --bad: #dc2626;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    max-width: 100%;
    overflow-x: hidden;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.5;
  }
  .wrap {
    max-width: 1040px;
    margin: 0 auto;
    padding: 20px 16px 48px;
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    margin-bottom: 20px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--border);
  }
  .brand h1 {
    margin: 0;
    font-size: 1.35rem;
    letter-spacing: -0.02em;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .badge {
    font-size: 0.7rem;
    font-family: var(--mono);
    padding: 2px 7px;
    border-radius: 999px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    color: var(--accent);
  }
  .brand p {
    margin: 4px 0 0;
    font-size: 0.88rem;
    color: var(--muted);
  }
  .controls {
    display: flex;
    gap: 8px;
    align-items: center;
    flex-wrap: wrap;
  }
  button {
    font-family: var(--sans);
    font-size: 0.85rem;
    font-weight: 600;
    padding: 8px 14px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--surface-2);
    color: var(--text);
    cursor: pointer;
    transition: border-color 0.15s, background 0.15s;
  }
  button:hover { border-color: var(--accent); }
  button.primary {
    background: var(--accent);
    color: #06131f;
    border-color: var(--accent);
  }
  button.primary:hover { filter: brightness(1.08); }
  .tabs {
    display: flex;
    gap: 8px;
    margin-bottom: 16px;
    flex-wrap: wrap;
  }
  .tab.active {
    background: var(--accent);
    color: #06131f;
    border-color: var(--accent);
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px;
    margin-bottom: 16px;
    max-width: 100%;
  }
  .card h2 {
    margin: 0 0 12px;
    font-size: 1rem;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  label {
    display: block;
    font-size: 0.82rem;
    color: var(--muted);
    margin-bottom: 6px;
    font-weight: 600;
  }
  textarea, input[type="text"] {
    width: 100%;
    max-width: 100%;
    font-family: var(--mono);
    font-size: 0.85rem;
    padding: 10px 12px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--bg);
    color: var(--text);
    resize: vertical;
  }
  textarea:focus, input[type="text"]:focus {
    outline: none;
    border-color: var(--accent);
  }
  .opts {
    display: flex;
    gap: 14px;
    flex-wrap: wrap;
    margin: 12px 0;
    font-size: 0.84rem;
  }
  .opts label {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    margin: 0;
    color: var(--text);
    font-weight: 500;
    cursor: pointer;
  }
  .presets {
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
    margin-bottom: 12px;
  }
  .presets button {
    font-size: 0.76rem;
    padding: 5px 10px;
  }
  .grid-2 {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 12px;
  }
  .kv-list {
    display: grid;
    grid-template-columns: minmax(100px, 130px) 1fr;
    gap: 8px 12px;
    font-size: 0.84rem;
  }
  .kv-k {
    color: var(--muted);
    font-family: var(--mono);
  }
  .kv-v {
    font-family: var(--mono);
    word-break: break-all;
    overflow-wrap: anywhere;
  }
  .code-box {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px;
    font-family: var(--mono);
    font-size: 0.83rem;
    word-break: break-all;
    overflow-wrap: anywhere;
  }
  .alert {
    padding: 8px 12px;
    border-radius: 8px;
    font-size: 0.83rem;
    margin-bottom: 8px;
    border-left: 3px solid var(--accent);
    background: var(--surface-2);
  }
  .alert.warn { border-left-color: var(--warn); }
  .alert.high { border-left-color: var(--bad); }
  .alert.info { border-left-color: var(--accent); }
  .table-wrap {
    width: 100%;
    overflow-x: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.82rem;
    font-family: var(--mono);
  }
  th, td {
    text-align: left;
    padding: 8px 10px;
    border-bottom: 1px solid var(--border);
    word-break: break-word;
    overflow-wrap: anywhere;
  }
  th {
    color: var(--muted);
    font-weight: 600;
    background: var(--surface-2);
  }
  .pill {
    display: inline-block;
    padding: 2px 6px;
    border-radius: 6px;
    font-size: 0.72rem;
    font-weight: 600;
    margin-right: 4px;
  }
  .pill.same { background: rgba(142,160,188,0.18); color: var(--muted); }
  .pill.added { background: rgba(52,211,153,0.18); color: var(--good); }
  .pill.removed { background: rgba(248,113,113,0.18); color: var(--bad); }
  .pill.changed { background: rgba(251,191,36,0.18); color: var(--warn); }
  .pill.tracker { background: rgba(129,140,248,0.2); color: var(--accent-2); }
  .hidden { display: none; }
  .error-box {
    color: var(--bad);
    background: rgba(248,113,113,0.1);
    border: 1px solid var(--bad);
    padding: 10px 12px;
    border-radius: 8px;
    font-size: 0.85rem;
    margin-top: 10px;
  }
  .muted { color: var(--muted); font-size: 0.83rem; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <h1>URL Lens <span class="badge">WHATWG + RFC 3986</span></h1>
      <p>Inspect, canonicalize, audit percent-encoding, and structurally diff URLs.</p>
    </div>
    <div class="controls">
      <button id="themeBtn" type="button">Light Mode</button>
    </div>
  </header>

  <div class="tabs">
    <button class="tab active" data-tab="inspect" type="button">Inspect & Canonicalize</button>
    <button class="tab" data-tab="diff" type="button">Structural Diff</button>
  </div>

  <section id="panel-inspect">
    <div class="card">
      <div class="presets">
        <button type="button" data-preset="https://api.example.com:443/v2/users/../search?q=node+v27&utm_source=hn&utm_medium=social&sort=desc&q=deno&fbclid=IwAR123#results">API + Trackers + Dupes</button>
        <button type="button" data-preset="http://admin:secret@staging.service.local:80/v1/export?format=ndjson&filter=status%3A200">Creds + HTTP + Default Port</button>
        <button type="button" data-preset="https://docs.example.org/guide/url-spec?lang=en&ref=nav#encoding">Clean Docs URL</button>
      </div>
      <label for="urlInput">Target URL</label>
      <textarea id="urlInput" rows="3" spellcheck="false">https://api.example.com:443/v2/users/../search?q=node+v27&utm_source=hn&utm_medium=social&sort=desc&q=deno&fbclid=IwAR123#results</textarea>
      <div class="opts">
        <label><input type="checkbox" id="optTrackers" checked> Strip tracking params</label>
        <label><input type="checkbox" id="optSort" checked> Sort query params</label>
        <label><input type="checkbox" id="optPort" checked> Strip default port</label>
        <label><input type="checkbox" id="optHash"> Strip #fragment</label>
      </div>
      <button id="inspectBtn" class="primary" type="button">Inspect URL</button>
      <div id="inspectErr" class="error-box hidden"></div>
    </div>

    <div id="inspectOut" class="hidden">
      <div class="card">
        <h2><span>Canonical URL</span><span id="bytesBadge" class="badge"></span></h2>
        <div id="canonBox" class="code-box"></div>
        <div style="margin-top:10px;"><button id="copyCanonBtn" type="button">Copy Canonical URL</button></div>
      </div>

      <div id="warningsCard" class="card hidden">
        <h2>Audit Findings</h2>
        <div id="warningsList"></div>
      </div>

      <div class="grid-2">
        <div class="card">
          <h2>Parsed Components</h2>
          <div id="compList" class="kv-list"></div>
        </div>
        <div class="card">
          <h2>Encoding Variants</h2>
          <div id="encList" class="kv-list"></div>
        </div>
      </div>

      <div class="card">
        <h2>Query Parameters (<span id="paramCount">0</span>)</h2>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Key</th><th>Decoded Value</th><th>Flags</th></tr></thead>
            <tbody id="paramTable"></tbody>
          </table>
        </div>
      </div>
    </div>
  </section>

  <section id="panel-diff" class="hidden">
    <div class="card">
      <div class="grid-2">
        <div>
          <label for="diffA">URL A (Baseline)</label>
          <textarea id="diffA" rows="3" spellcheck="false">https://api.example.com/v1/search?q=url+parser&limit=20&utm_source=web#top</textarea>
        </div>
        <div>
          <label for="diffB">URL B (Candidate)</label>
          <textarea id="diffB" rows="3" spellcheck="false">https://api.example.com/v2/search?q=url+parser&limit=50&sort=asc#results</textarea>
        </div>
      </div>
      <div style="margin-top:12px;">
        <button id="diffBtn" class="primary" type="button">Compare URLs</button>
      </div>
      <div id="diffErr" class="error-box hidden"></div>
    </div>

    <div id="diffOut" class="hidden">
      <div class="card">
        <h2><span>Component Diff</span><span id="diffSummary" class="badge"></span></h2>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Component</th><th>URL A</th><th>URL B</th><th>Status</th></tr></thead>
            <tbody id="diffCompTable"></tbody>
          </table>
        </div>
      </div>
      <div class="card">
        <h2>Query Parameter Diff</h2>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Key</th><th>URL A</th><th>URL B</th><th>Status</th></tr></thead>
            <tbody id="diffQueryTable"></tbody>
          </table>
        </div>
      </div>
    </div>
  </section>
</div>
<script>
(function() {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));

  const themeBtn = $("themeBtn");
  themeBtn.addEventListener("click", () => {
    const root = document.documentElement;
    const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    themeBtn.textContent = next === "dark" ? "Light Mode" : "Dark Mode";
  });

  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const t = btn.getAttribute("data-tab");
      $("panel-inspect").classList.toggle("hidden", t !== "inspect");
      $("panel-diff").classList.toggle("hidden", t !== "diff");
    });
  });

  document.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("urlInput").value = btn.getAttribute("data-preset");
      runInspect();
    });
  });

  async function runInspect() {
    $("inspectErr").classList.add("hidden");
    try {
      const res = await fetch("/api/inspect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: $("urlInput").value,
          stripTrackers: $("optTrackers").checked,
          sortParams: $("optSort").checked,
          stripDefaultPort: $("optPort").checked,
          stripFragment: $("optHash").checked
        })
      });
      const data = await res.json();
      if (!data.ok) {
        $("inspectErr").textContent = data.error || "Failed to inspect URL.";
        $("inspectErr").classList.remove("hidden");
        $("inspectOut").classList.add("hidden");
        return;
      }
      $("inspectOut").classList.remove("hidden");
      $("canonBox").textContent = data.canonical;
      $("bytesBadge").textContent = data.bytesSaved > 0 ? ("-" + data.bytesSaved + " chars") : (data.bytesSaved < 0 ? ("+" + Math.abs(data.bytesSaved) + " chars") : "0 delta");

      if (data.warnings.length > 0) {
        $("warningsCard").classList.remove("hidden");
        $("warningsList").innerHTML = data.warnings.map((w) => '<div class="alert ' + esc(w.level) + '">' + esc(w.message) + '</div>').join("");
      } else {
        $("warningsCard").classList.add("hidden");
      }

      $("compList").innerHTML = Object.entries(data.components).map(([k, v]) =>
        '<div class="kv-k">' + esc(k) + '</div><div class="kv-v">' + (v ? esc(v) : '<span class="muted">(empty)</span>') + '</div>'
      ).join("");

      $("encList").innerHTML = Object.entries(data.encodings).map(([k, v]) =>
        '<div class="kv-k">' + esc(k) + '</div><div class="kv-v">' + esc(v) + '</div>'
      ).join("");

      $("paramCount").textContent = String(data.params.length);
      if (data.params.length === 0) {
        $("paramTable").innerHTML = '<tr><td colspan="3" class="muted">No query parameters</td></tr>';
      } else {
        $("paramTable").innerHTML = data.params.map((p) => {
          const flags = [];
          if (p.isTracker) flags.push('<span class="pill tracker">tracker</span>');
          if (p.duplicate) flags.push('<span class="pill changed">duplicate</span>');
          if (p.hasPlus) flags.push('<span class="pill same">+ space</span>');
          if (p.decodeError) flags.push('<span class="pill removed">bad %</span>');
          return '<tr><td>' + esc(p.key) + '</td><td>' + esc(p.val) + '</td><td>' + (flags.join("") || '<span class="muted">clean</span>') + '</td></tr>';
        }).join("");
      }
    } catch (err) {
      $("inspectErr").textContent = "Request error: " + err.message;
      $("inspectErr").classList.remove("hidden");
    }
  }

  $("inspectBtn").addEventListener("click", runInspect);
  $("copyCanonBtn").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("canonBox").textContent);
      $("copyCanonBtn").textContent = "Copied!";
      setTimeout(() => { $("copyCanonBtn").textContent = "Copy Canonical URL"; }, 1400);
    } catch {}
  });

  async function runDiff() {
    $("diffErr").classList.add("hidden");
    try {
      const res = await fetch("/api/diff", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ urlA: $("diffA").value, urlB: $("diffB").value })
      });
      const data = await res.json();
      if (!data.ok) {
        $("diffErr").textContent = data.error || "Failed to diff URLs.";
        $("diffErr").classList.remove("hidden");
        $("diffOut").classList.add("hidden");
        return;
      }
      $("diffOut").classList.remove("hidden");
      $("diffSummary").textContent = data.identical ? "Identical" : (data.summary.changedComponents + " comp / " + data.summary.changedParams + " param diff");

      $("diffCompTable").innerHTML = data.componentDiff.map((c) =>
        '<tr><td>' + esc(c.field) + '</td><td>' + esc(c.a || "-") + '</td><td>' + esc(c.b || "-") + '</td><td><span class="pill ' + esc(c.status) + '">' + esc(c.status) + '</span></td></tr>'
      ).join("");

      if (data.queryDiff.length === 0) {
        $("diffQueryTable").innerHTML = '<tr><td colspan="4" class="muted">No query parameters in either URL</td></tr>';
      } else {
        $("diffQueryTable").innerHTML = data.queryDiff.map((q) =>
          '<tr><td>' + esc(q.key) + '</td><td>' + esc(q.a === null ? "-" : q.a) + '</td><td>' + esc(q.b === null ? "-" : q.b) + '</td><td><span class="pill ' + esc(q.status) + '">' + esc(q.status) + '</span></td></tr>'
        ).join("");
      }
    } catch (err) {
      $("diffErr").textContent = "Request error: " + err.message;
      $("diffErr").classList.remove("hidden");
    }
  }

  $("diffBtn").addEventListener("click", runDiff);
  runInspect();
})();
</script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "GET" && path === "/health") {
      return jsonResponse({ ok: true });
    }

    if (request.method === "GET" && path === "/") {
      return new Response(HTML, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          ...SECURITY_HEADERS
        }
      });
    }

    if (request.method === "POST" && path === "/api/inspect") {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
      }
      const result = inspectUrl(body.url, body);
      return jsonResponse(result, result.ok ? 200 : 400);
    }

    if (request.method === "POST" && path === "/api/diff") {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
      }
      const result = diffUrls(body.urlA, body.urlB);
      return jsonResponse(result, result.ok ? 200 : 400);
    }

    return jsonResponse({ ok: false, error: "Not found" }, 404);
  }
};