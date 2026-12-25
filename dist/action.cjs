"use strict";
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/main.mjs
var main_exports = {};
__export(main_exports, {
  annotate: () => annotate,
  appendSummary: () => appendSummary,
  prNumberFromEvent: () => prNumberFromEvent,
  run: () => run,
  setOutput: () => setOutput,
  upsertPrComment: () => upsertPrComment
});
module.exports = __toCommonJS(main_exports);
var import_node_fs = __toESM(require("node:fs"), 1);

// src/core.mjs
var ACTION_VERSION = "1.0.0";
var COMMENT_MARKER = "<!-- geo-domain-audit-action -->";
var ENDPOINTS = {
  geoDirect: "https://geo-seo-audit-api.minjae-nova.workers.dev",
  emailDirect: "https://domain-audit-api.minjae-nova.workers.dev",
  geoRapidHost: "geo-and-ai-search-readiness-audit.p.rapidapi.com",
  emailRapidHost: "email-deliverability-and-domain-audit.p.rapidapi.com"
};
var LINKS = {
  rapidGeo: "https://rapidapi.com/minjaenova/api/geo-and-ai-search-readiness-audit",
  rapidEmail: "https://rapidapi.com/minjaenova/api/email-deliverability-and-domain-audit",
  dataset: "https://vortex4844.gumroad.com/l/tech-saas-intelligence-2026",
  benchmark: "https://github.com/matkang/saas-geo-security-benchmark-2026",
  repo: "https://github.com/matkang/geo-domain-audit-action"
};
var BENCHMARK = {
  companies: 621,
  llmsTxtAdoption: 70.4,
  llmsTxtSites: 503,
  dmarcReject: 59.1,
  dmarcEnforced: 95.8,
  spfPass: 37.4,
  geoMedian: 90,
  geoMean: 84,
  emailMedian: 82,
  domainMedian: 73,
  mtaSts: 13
};
var AI_BOTS = ["GPTBot", "ClaudeBot", "PerplexityBot", "Google-Extended"];
var InputError = class extends Error {
};
var AuditError = class extends Error {
  constructor(message, info = {}) {
    super(message);
    this.info = info;
  }
};
function getInput(env, name, fallback = "") {
  const key = "INPUT_" + name.replace(/ /g, "_").toUpperCase();
  const v = env[key] ?? env[key.replace(/-/g, "_")];
  if (v === void 0 || v === null || String(v).trim() === "") return fallback;
  return String(v).trim();
}
function parseBoolean(value, name, fallback) {
  if (value === void 0 || value === null || String(value).trim() === "") return fallback;
  const v = String(value).trim().toLowerCase();
  if (["true", "1", "yes", "on"].includes(v)) return true;
  if (["false", "0", "no", "off"].includes(v)) return false;
  throw new InputError(`Input "${name}" must be true or false (got "${value}").`);
}
function parseScore(value, name, fallback = 0) {
  if (value === void 0 || value === null || String(value).trim() === "") return fallback;
  const n = Number(String(value).trim());
  if (!Number.isFinite(n) || n < 0 || n > 100) {
    throw new InputError(`Input "${name}" must be a number between 0 and 100 (got "${value}").`);
  }
  return n;
}
function normalizeDomain(raw) {
  let v = String(raw ?? "").trim();
  if (!v) throw new InputError('Input "domain" is required (for example: stripe.com).');
  v = v.replace(/^<|>$/g, "");
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) v = "https://" + v;
  let u;
  try {
    u = new URL(v);
  } catch {
    throw new InputError(`Input "domain" is not a valid domain or URL: "${raw}".`);
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new InputError(`Input "domain" must be an http(s) URL or bare domain (got "${raw}").`);
  }
  let host = u.hostname.toLowerCase().replace(/\.+$/, "");
  if (!host || !host.includes(".") || /[^a-z0-9.\-\[\]:]/.test(host)) {
    try {
      host = host;
    } catch {
    }
  }
  if (!host || !/^[a-z0-9.\-]+$/.test(host) || !host.includes(".") || host.startsWith(".") || host.includes("..")) {
    throw new InputError(`Input "domain" is not a valid public domain: "${raw}".`);
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    throw new InputError(`Input "domain" must be a public domain name, not an IP address or internal host: "${raw}".`);
  }
  const path = u.pathname && u.pathname !== "/" ? u.pathname : "";
  return { host, geoTarget: path ? `https://${host}${path}` : host, hadPath: Boolean(path) };
}
function readConfig(env) {
  const domainRaw = getInput(env, "domain");
  const domain = normalizeDomain(domainRaw);
  return {
    domain,
    minGeoScore: parseScore(getInput(env, "min-geo-score"), "min-geo-score", 0),
    minEmailScore: parseScore(getInput(env, "min-email-score"), "min-email-score", 0),
    requireLlmsTxt: parseBoolean(getInput(env, "require-llms-txt"), "require-llms-txt", false),
    requireDmarcReject: parseBoolean(getInput(env, "require-dmarc-reject"), "require-dmarc-reject", false),
    rapidApiKey: getInput(env, "rapidapi-key", ""),
    commentPr: parseBoolean(getInput(env, "comment-pr"), "comment-pr", true),
    githubToken: getInput(env, "github-token", ""),
    failOnError: parseBoolean(getInput(env, "fail-on-error"), "fail-on-error", true)
  };
}
var sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function retryDelayMs(res, attempt) {
  const ra = res && res.headers && typeof res.headers.get === "function" ? Number(res.headers.get("retry-after")) : NaN;
  if (Number.isFinite(ra) && ra > 0) return Math.min(ra * 1e3, 15e3);
  return Math.min(1e3 * 2 ** attempt, 8e3);
}
async function fetchJson(url, { headers = {}, fetchFn = fetch, timeoutMs = 3e4, retries = 2, sleepFn = sleep } = {}) {
  let lastErr = null;
  for (let attempt = 0; attempt <= retries; attempt++) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    let res;
    try {
      res = await fetchFn(url, {
        method: "GET",
        headers: { accept: "application/json", "user-agent": `geo-domain-audit-action/${ACTION_VERSION}`, ...headers },
        signal: ctrl.signal,
        redirect: "follow"
      });
    } catch (err) {
      clearTimeout(timer);
      lastErr = new AuditError(`Network error calling ${safeUrl(url)}: ${err && err.name === "AbortError" ? `timed out after ${timeoutMs} ms` : err && err.message || err}`, { kind: "network" });
      if (attempt < retries) {
        await sleepFn(retryDelayMs(null, attempt));
        continue;
      }
      throw lastErr;
    }
    clearTimeout(timer);
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    if (res.ok && json && typeof json === "object") return { status: res.status, json, headers: res.headers };
    const apiMsg = json && (json.message || json.error && (json.error.message || json.error) || json.detail);
    const retryable = res.status === 429 || res.status >= 500;
    lastErr = new AuditError(
      `HTTP ${res.status} from ${safeUrl(url)}${apiMsg ? `: ${String(apiMsg).slice(0, 300)}` : json ? "" : " (non-JSON response)"}`,
      { kind: res.status === 429 ? "rate_limit" : res.status === 401 || res.status === 403 ? "auth" : res.status >= 500 ? "server" : "client", status: res.status }
    );
    if (retryable && attempt < retries) {
      await sleepFn(retryDelayMs(res, attempt));
      continue;
    }
    throw lastErr;
  }
  throw lastErr || new AuditError("Unknown request failure");
}
function safeUrl(url) {
  try {
    const u = new URL(url);
    return u.origin + u.pathname;
  } catch {
    return String(url);
  }
}
async function callAuditApi({ kind, target, rapidApiKey, fetchFn = fetch, sleepFn = sleep, warn = () => {
}, endpoints = ENDPOINTS }) {
  const isGeo = kind === "geo";
  const directBase = (isGeo ? process.env.GEO_AUDIT_API_BASE : process.env.DOMAIN_AUDIT_API_BASE) || (isGeo ? endpoints.geoDirect : endpoints.emailDirect);
  const rapidHost = isGeo ? endpoints.geoRapidHost : endpoints.emailRapidHost;
  const rapidBase = (isGeo ? process.env.RAPIDAPI_GEO_BASE : process.env.RAPIDAPI_EMAIL_BASE) || `https://${rapidHost}`;
  const path = isGeo ? "/v1/geo-audit" : "/v1/audit";
  const param = isGeo ? "url" : "domain";
  const qs = `?${param}=${encodeURIComponent(target)}`;
  const label = isGeo ? "GEO audit API" : "Email & domain audit API";
  if (rapidApiKey) {
    try {
      const r = await fetchJson(rapidBase.replace(/\/$/, "") + path + qs, {
        headers: { "x-rapidapi-key": rapidApiKey, "x-rapidapi-host": rapidHost },
        fetchFn,
        sleepFn,
        retries: 1
      });
      return { json: r.json, via: "rapidapi" };
    } catch (err) {
      const k = err && err.info && err.info.kind;
      const reason = k === "auth" ? "RapidAPI key was rejected or is not subscribed to this API" : k === "rate_limit" ? "RapidAPI quota or rate limit reached" : "RapidAPI gateway error";
      warn(`${label}: ${reason} (${err.message}). Falling back to the public endpoint.`);
    }
  }
  try {
    const r = await fetchJson(directBase.replace(/\/$/, "") + path + qs, { fetchFn, sleepFn, retries: 2 });
    return { json: r.json, via: "public" };
  } catch (err) {
    if (err && err.info && err.info.kind === "rate_limit") {
      throw new AuditError(
        `${label} is rate-limited (HTTP 429) on the public tier. ${rapidApiKey ? "" : "Provide the rapidapi-key input with a RapidAPI subscription for higher limits: "}${isGeo ? LINKS.rapidGeo : LINKS.rapidEmail}`,
        err.info
      );
    }
    throw new AuditError(`${label} failed: ${err.message}`, err.info || {});
  }
}
function num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}
function extractGeo(json) {
  if (!json || typeof json !== "object" || json.success === false) {
    throw new AuditError("GEO audit API returned an unsuccessful response.");
  }
  const score = num(json.geoScore);
  if (score === null) throw new AuditError("GEO audit API response is missing geoScore.");
  const ai = json.aiCrawlers || {};
  const llms = ai.llmsTxt || {};
  const crawlers = Array.isArray(ai.crawlers) ? ai.crawlers : [];
  const bots = {};
  for (const b of AI_BOTS) {
    const c = crawlers.find((x) => x && String(x.bot).toLowerCase() === b.toLowerCase());
    bots[b] = c ? String(c.access || "unknown") : "unknown";
  }
  const bd = json.breakdown || {};
  const breakdown = {};
  for (const k of ["aiCrawlability", "llmsTxtReadiness", "structuredData", "technicalSeo"]) {
    breakdown[k] = bd[k] ? { score: num(bd[k].score), grade: bd[k].grade || "" } : null;
  }
  const sd = json.structuredData || {};
  const types = sd.structuredData && Array.isArray(sd.structuredData.types) ? sd.structuredData.types : [];
  const sm = json.sitemap || {};
  return {
    score,
    grade: json.grade || "",
    finalUrl: json.finalUrl || json.url || "",
    hasLlmsTxt: llms.exists === true,
    llmsTxtUrl: llms.url || "",
    llmsTxtLinks: num(llms.linkCount),
    hasLlmsFullTxt: Boolean(ai.llmsFullTxt && ai.llmsFullTxt.exists === true),
    robotsFound: Boolean(ai.robotsTxt && ai.robotsTxt.found === true),
    bots,
    breakdown,
    jsonLdTypes: types.map(String),
    sitemapFound: Boolean(sm.sitemapUrl) && sm.type !== "none" && sm.type !== void 0 && sm.type !== null,
    sitemapUrl: sm.sitemapUrl || "",
    sitemapType: sm.type || "",
    recommendations: Array.isArray(json.recommendations) ? json.recommendations : []
  };
}
function extractEmail(json) {
  if (!json || typeof json !== "object" || json.success === false) {
    throw new AuditError("Email & domain audit API returned an unsuccessful response.");
  }
  const score = num(json.overallScore);
  if (score === null) throw new AuditError("Email & domain audit API response is missing overallScore.");
  const d = json.deliverability || {};
  const s = json.summary || {};
  const dmarc = d.dmarc || {};
  let policy = s.dmarcPolicy ?? dmarc.policy ?? null;
  if (!dmarc.found && (policy === null || policy === void 0 || policy === "")) policy = "missing";
  if (policy === null || policy === void 0 || policy === "") policy = dmarc.found ? "unknown" : "missing";
  const spf = d.spf || {};
  const headers = json.securityHeaders || {};
  return {
    score,
    grade: json.overallGrade || "",
    deliverabilityScore: num(d.score),
    deliverabilityGrade: d.grade || "",
    dmarcPolicy: String(policy).toLowerCase(),
    dmarcFound: dmarc.found === true,
    dmarcPct: num(dmarc.pct),
    spfFound: spf.found === true,
    spfStatus: String(s.spfStatus || spf.status || "unknown"),
    spfAll: spf.all || "",
    spfLookups: spf.dnsLookupCount ? num(spf.dnsLookupCount.total) : null,
    bimi: Boolean(d.bimi && d.bimi.found === true),
    mtaSts: Boolean(d.mtaSts && d.mtaSts.found === true),
    tlsRpt: Boolean(d.tlsRpt && d.tlsRpt.found === true),
    dkimSelectors: Array.isArray(s.dkimSelectorsFound) ? s.dkimSelectorsFound.map(String) : [],
    mxProvider: s.mailProvider || d.mx && d.mx.provider || "",
    headersScore: num(headers.score ?? s.securityHeadersScore),
    headersGrade: headers.grade || "",
    dnssec: s.dnssecEnabled === true,
    topRisks: Array.isArray(json.topRisks) ? json.topRisks : [],
    fixes: Array.isArray(d.fixes) ? d.fixes : []
  };
}
function evaluateGates(cfg, geo, email) {
  const checks = [];
  checks.push({
    name: "GEO score",
    requirement: cfg.minGeoScore > 0 ? `>= ${cfg.minGeoScore}` : "not enforced",
    actual: geo ? String(geo.score) : "n/a",
    enforced: cfg.minGeoScore > 0,
    ok: geo ? geo.score >= cfg.minGeoScore : false
  });
  checks.push({
    name: "Email & domain score",
    requirement: cfg.minEmailScore > 0 ? `>= ${cfg.minEmailScore}` : "not enforced",
    actual: email ? String(email.score) : "n/a",
    enforced: cfg.minEmailScore > 0,
    ok: email ? email.score >= cfg.minEmailScore : false
  });
  checks.push({
    name: "llms.txt",
    requirement: cfg.requireLlmsTxt ? "required" : "not enforced",
    actual: geo ? geo.hasLlmsTxt ? "present" : "missing" : "n/a",
    enforced: cfg.requireLlmsTxt,
    ok: geo ? !cfg.requireLlmsTxt || geo.hasLlmsTxt : false
  });
  checks.push({
    name: "DMARC p=reject",
    requirement: cfg.requireDmarcReject ? "required" : "not enforced",
    actual: email ? email.dmarcPolicy : "n/a",
    enforced: cfg.requireDmarcReject,
    ok: email ? !cfg.requireDmarcReject || email.dmarcPolicy === "reject" : false
  });
  const passed = Boolean(geo && email) && checks.every((c) => c.ok);
  const failures = checks.filter((c) => !c.ok && (c.enforced || !geo || !email)).map((c) => {
    if (c.name === "GEO score") return `GEO score ${c.actual} is below min-geo-score ${cfg.minGeoScore}`;
    if (c.name === "Email & domain score") return `Email & domain score ${c.actual} is below min-email-score ${cfg.minEmailScore}`;
    if (c.name === "llms.txt") return "require-llms-txt is true but no valid llms.txt was found";
    return `require-dmarc-reject is true but DMARC policy is "${c.actual}"`;
  });
  return { passed, checks, failures };
}

// src/report.mjs
var esc = (v) => String(v ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ").replace(/</g, "&lt;").replace(/>/g, "&gt;");
var yn = (b) => b ? "\u2705 yes" : "\u274C no";
var accessIcon = (a) => a === "allowed" ? "\u2705 allowed" : a === "partial" ? "\u26A0\uFE0F partial" : a === "blocked" ? "\u274C blocked" : "\u2754 " + esc(a);
function statusIcon(passed, errored) {
  if (errored) return "\u26A0\uFE0F";
  return passed ? "\u2705" : "\u274C";
}
function compare(value, bench, higherIsBetter = true) {
  if (value === null || value === void 0) return "\u2014";
  if (value > bench) return higherIsBetter ? "above median" : "above";
  if (value === bench) return "at median";
  return "below median";
}
function buildReport({ cfg, geo, email, gates, errors = [], via = {}, compact = false }) {
  const host = cfg.domain.host;
  const errored = errors.length > 0;
  const lines = [];
  const title = `## ${statusIcon(gates.passed, errored)} GEO & Domain Security Audit \u2014 \`${esc(host)}\``;
  lines.push(title, "");
  if (errored) {
    lines.push("> **Audit incomplete.** " + errors.map(esc).join(" "), "");
  } else if (!gates.passed) {
    lines.push("> **Gate failed:** " + gates.failures.map(esc).join("; "), "");
  } else {
    lines.push("> All configured gates passed.", "");
  }
  lines.push("| Metric | " + esc(host) + " | 2026 SaaS benchmark (" + BENCHMARK.companies + " companies) |", "|---|---|---|");
  if (geo) {
    lines.push(`| GEO / AI-search score | **${geo.score}/100**${geo.grade ? " (" + esc(geo.grade) + ")" : ""} | median ${BENCHMARK.geoMedian} \xB7 ${compare(geo.score, BENCHMARK.geoMedian)} |`);
    lines.push(`| llms.txt | ${yn(geo.hasLlmsTxt)} | ${BENCHMARK.llmsTxtAdoption}% of audited sites publish one |`);
  }
  if (email) {
    lines.push(`| Email & domain security score | **${email.score}/100**${email.grade ? " (" + esc(email.grade) + ")" : ""} | combined domain median ${BENCHMARK.domainMedian} |`);
    const pol = email.dmarcPolicy;
    lines.push(`| DMARC policy | ${pol === "reject" ? "\u2705" : pol === "quarantine" ? "\u26A0\uFE0F" : "\u274C"} \`p=${esc(pol)}\` | ${BENCHMARK.dmarcReject}% enforce \`p=reject\` \xB7 ${BENCHMARK.dmarcEnforced}% enforcing |`);
    lines.push(`| SPF | ${email.spfStatus === "pass" ? "\u2705" : email.spfStatus === "fail" ? "\u274C" : "\u26A0\uFE0F"} ${esc(email.spfStatus)}${email.spfAll ? " (`" + esc(email.spfAll) + "`)" : ""} | ${BENCHMARK.spfPass}% pass SPF evaluation |`);
  }
  lines.push("");
  if (geo) {
    lines.push("### AI crawler access (robots.txt)", "");
    lines.push("| Crawler | Access |", "|---|---|");
    for (const b of AI_BOTS) lines.push(`| ${b} | ${accessIcon(geo.bots[b])} |`);
    lines.push("");
    if (!compact) {
      const bd = geo.breakdown;
      lines.push("| GEO breakdown | Score | Grade |", "|---|---|---|");
      const labels = { aiCrawlability: "AI crawlability", llmsTxtReadiness: "llms.txt readiness", structuredData: "Structured data (JSON-LD)", technicalSeo: "Technical SEO" };
      for (const k of Object.keys(labels)) if (bd[k]) lines.push(`| ${labels[k]} | ${bd[k].score ?? "\u2014"} | ${esc(bd[k].grade)} |`);
      lines.push("");
      lines.push(`- JSON-LD types: ${geo.jsonLdTypes.length ? geo.jsonLdTypes.map((t) => "`" + esc(t) + "`").join(", ") : "none detected"}`);
      lines.push(`- XML sitemap: ${geo.sitemapFound ? "\u2705 " + esc(geo.sitemapUrl || geo.sitemapType) : "\u274C not found"}`);
      lines.push(`- llms-full.txt: ${geo.hasLlmsFullTxt ? "\u2705 present" : "\u2014 not present"}`);
      lines.push("");
    }
  }
  if (email && !compact) {
    lines.push("### Email authentication & transport", "");
    lines.push("| Check | Result |", "|---|---|");
    lines.push(`| Mail provider (MX) | ${esc(email.mxProvider || "\u2014")} |`);
    lines.push(`| DKIM selectors found | ${email.dkimSelectors.length ? email.dkimSelectors.map((s) => "`" + esc(s) + "`").join(", ") : "none of the probed selectors"} |`);
    lines.push(`| SPF DNS lookups | ${email.spfLookups ?? "\u2014"} / 10 |`);
    lines.push(`| MTA-STS | ${yn(email.mtaSts)} |`);
    lines.push(`| TLS-RPT | ${yn(email.tlsRpt)} |`);
    lines.push(`| BIMI | ${yn(email.bimi)} |`);
    lines.push(`| HTTP security headers | ${email.headersScore ?? "\u2014"}${email.headersGrade ? "/100 (" + esc(email.headersGrade) + ")" : ""} |`);
    lines.push(`| DNSSEC | ${yn(email.dnssec)} |`);
    lines.push("");
  }
  lines.push("### CI gates", "");
  lines.push("| Gate | Requirement | Actual | Result |", "|---|---|---|---|");
  for (const c of gates.checks) {
    const res = !c.enforced ? "\u2796 skipped" : c.ok ? "\u2705 pass" : "\u274C fail";
    lines.push(`| ${esc(c.name)} | ${esc(c.requirement)} | ${esc(c.actual)} | ${res} |`);
  }
  lines.push("");
  if (!compact) {
    const fixes = [];
    if (geo) {
      for (const r of geo.recommendations) if (r && r.priority !== "info") fixes.push({ severity: r.priority || "", text: r.issue ? r.issue + (r.fix ? " " + r.fix : "") : r.fix || "" });
    }
    if (email) for (const r of email.topRisks) fixes.push({ severity: r.severity || "", text: r.message || "" });
    const order = { critical: 0, high: 1, medium: 2, low: 3 };
    fixes.sort((a, b) => (order[a.severity] ?? 4) - (order[b.severity] ?? 4));
    const seen = /* @__PURE__ */ new Set();
    const top = fixes.filter((f) => f.text && !seen.has(f.text) && seen.add(f.text)).slice(0, 5);
    if (top.length) {
      lines.push("### Top recommended fixes", "");
      for (const f of top) lines.push(`- **${esc(f.severity || "note")}** \u2014 ${esc(f.text)}`);
      lines.push("");
    }
  }
  const viaText = [via.geo ? `GEO via ${via.geo}` : "", via.email ? `email via ${via.email}` : ""].filter(Boolean).join(" \xB7 ");
  lines.push(
    "---",
    `<sub>Powered by [GEO & AI-Search Readiness Audit API](${LINKS.rapidGeo}) \xB7 [Email Deliverability & Domain Audit API](${LINKS.rapidEmail}) \xB7 [Full 621-company benchmark dataset ($29)](${LINKS.dataset}) \xB7 [open benchmark on GitHub](${LINKS.benchmark})${viaText ? " \xB7 " + viaText : ""} \xB7 geo-domain-audit-action v${ACTION_VERSION}</sub>`
  );
  return lines.join("\n") + "\n";
}
function buildComment(args) {
  return COMMENT_MARKER + "\n" + buildReport({ ...args, compact: false });
}

// src/main.mjs
var escData = (s) => String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
var escProp = (s) => escData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");
function annotate(kind, message, props = {}) {
  const p = Object.entries(props).filter(([, v]) => v !== void 0 && v !== null && v !== "").map(([k, v]) => `${k}=${escProp(v)}`).join(",");
  process.stdout.write(`::${kind}${p ? " " + p : ""}::${escData(message)}
`);
}
function setOutput(name, value, env = process.env) {
  const v = String(value);
  if (env.GITHUB_OUTPUT) import_node_fs.default.appendFileSync(env.GITHUB_OUTPUT, `${name}=${v}
`);
  else process.stdout.write(`[output] ${name}=${v}
`);
}
function appendSummary(md, env = process.env) {
  if (env.GITHUB_STEP_SUMMARY) import_node_fs.default.appendFileSync(env.GITHUB_STEP_SUMMARY, md + "\n");
}
async function ghRequest(fetchFn, method, url, token, body) {
  const res = await fetchFn(url, {
    method,
    headers: {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
      "user-agent": "geo-domain-audit-action",
      "x-github-api-version": "2022-11-28"
    },
    body: body ? JSON.stringify(body) : void 0
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
  }
  return { ok: res.ok, status: res.status, json };
}
function prNumberFromEvent(env = process.env) {
  const name = env.GITHUB_EVENT_NAME || "";
  if (name !== "pull_request" && name !== "pull_request_target") return null;
  if (!env.GITHUB_EVENT_PATH || !import_node_fs.default.existsSync(env.GITHUB_EVENT_PATH)) return null;
  try {
    const ev = JSON.parse(import_node_fs.default.readFileSync(env.GITHUB_EVENT_PATH, "utf8"));
    const n = ev.pull_request && ev.pull_request.number ? ev.pull_request.number : ev.number;
    return Number.isInteger(n) ? n : null;
  } catch {
    return null;
  }
}
async function upsertPrComment({ token, repo, prNumber, body, apiUrl, fetchFn = fetch }) {
  const base = (apiUrl || "https://api.github.com").replace(/\/$/, "");
  let existing = null;
  for (let page = 1; page <= 10 && !existing; page++) {
    const list = await ghRequest(fetchFn, "GET", `${base}/repos/${repo}/issues/${prNumber}/comments?per_page=100&page=${page}`, token);
    if (!list.ok) return { ok: false, reason: `listing PR comments failed: HTTP ${list.status}` };
    const comments = Array.isArray(list.json) ? list.json : [];
    existing = comments.find((c) => typeof c.body === "string" && c.body.includes(COMMENT_MARKER)) || null;
    if (comments.length < 100) break;
  }
  if (existing) {
    const upd = await ghRequest(fetchFn, "PATCH", `${base}/repos/${repo}/issues/comments/${existing.id}`, token, { body });
    return upd.ok ? { ok: true, action: "updated", id: existing.id } : { ok: false, reason: `updating PR comment failed: HTTP ${upd.status}` };
  }
  const created = await ghRequest(fetchFn, "POST", `${base}/repos/${repo}/issues/${prNumber}/comments`, token, { body });
  return created.ok ? { ok: true, action: "created", id: created.json && created.json.id } : { ok: false, reason: `creating PR comment failed: HTTP ${created.status}` };
}
async function run(env = process.env, deps = {}) {
  const fetchFn = deps.fetchFn || fetch;
  const sleepFn = deps.sleepFn;
  let cfg;
  try {
    cfg = readConfig(env);
  } catch (err) {
    annotate("error", err.message);
    setOutput("passed", "false", env);
    return 1;
  }
  const warnings = [];
  const warn = (m) => {
    warnings.push(m);
    annotate("warning", m);
  };
  const errors = [];
  const via = {};
  let geo = null;
  let email = null;
  const [geoRes, emailRes] = await Promise.allSettled([
    callAuditApi({ kind: "geo", target: cfg.domain.geoTarget, rapidApiKey: cfg.rapidApiKey, fetchFn, sleepFn, warn }),
    callAuditApi({ kind: "email", target: cfg.domain.host, rapidApiKey: cfg.rapidApiKey, fetchFn, sleepFn, warn })
  ]);
  if (geoRes.status === "fulfilled") {
    try {
      geo = extractGeo(geoRes.value.json);
      via.geo = geoRes.value.via;
    } catch (e) {
      errors.push(e.message);
    }
  } else errors.push(geoRes.reason && geoRes.reason.message ? geoRes.reason.message : String(geoRes.reason));
  if (emailRes.status === "fulfilled") {
    try {
      email = extractEmail(emailRes.value.json);
      via.email = emailRes.value.via;
    } catch (e) {
      errors.push(e.message);
    }
  } else errors.push(emailRes.reason && emailRes.reason.message ? emailRes.reason.message : String(emailRes.reason));
  const gates = evaluateGates(cfg, geo, email);
  const errored = errors.length > 0;
  const passed = !errored && gates.passed;
  setOutput("geo-score", geo ? geo.score : "", env);
  setOutput("email-score", email ? email.score : "", env);
  setOutput("email-grade", email ? email.grade : "", env);
  setOutput("has-llms-txt", geo ? String(geo.hasLlmsTxt) : "", env);
  setOutput("dmarc-policy", email ? email.dmarcPolicy : "", env);
  setOutput("passed", String(passed), env);
  const reportArgs = { cfg, geo, email, gates: { ...gates, passed }, errors, via };
  const summary = buildReport(reportArgs);
  appendSummary(summary, env);
  process.stdout.write("\n" + summary.replace(/<\/?sub>/g, "") + "\n");
  if (cfg.commentPr) {
    const pr = prNumberFromEvent(env);
    if (pr && cfg.githubToken && env.GITHUB_REPOSITORY) {
      try {
        const r = await upsertPrComment({
          token: cfg.githubToken,
          repo: env.GITHUB_REPOSITORY,
          prNumber: pr,
          body: buildComment(reportArgs),
          apiUrl: env.GITHUB_API_URL,
          fetchFn
        });
        if (r.ok) process.stdout.write(`PR comment ${r.action} (#${pr}).
`);
        else annotate("warning", `Could not post PR comment: ${r.reason}. Grant "pull-requests: write" to GITHUB_TOKEN if you want PR comments.`);
      } catch (e) {
        annotate("warning", `Could not post PR comment: ${e.message}`);
      }
    } else if (pr && !cfg.githubToken) {
      process.stdout.write("comment-pr is true but no github-token was provided; skipping PR comment.\n");
    }
  }
  if (errored) {
    for (const e of errors) annotate(cfg.failOnError ? "error" : "warning", e);
    return cfg.failOnError ? 1 : 0;
  }
  if (!gates.passed) {
    for (const f of gates.failures) annotate("error", `GEO & Domain Security Audit gate failed for ${cfg.domain.host}: ${f}`);
    return 1;
  }
  process.stdout.write(`\u2705 ${cfg.domain.host}: GEO ${geo.score}/100, email & domain ${email.score}/100 (${email.grade}), llms.txt ${geo.hasLlmsTxt ? "present" : "missing"}, DMARC p=${email.dmarcPolicy}.
`);
  return 0;
}
var isEntry = typeof require !== "undefined" && typeof module !== "undefined" && require.main === module;
if (isEntry || process.env.GEO_DOMAIN_AUDIT_RUN === "1") {
  run().then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      annotate("error", `Unexpected error: ${err && err.stack ? err.stack : err}`);
      process.exitCode = 1;
    }
  );
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  annotate,
  appendSummary,
  prNumberFromEvent,
  run,
  setOutput,
  upsertPrComment
});
