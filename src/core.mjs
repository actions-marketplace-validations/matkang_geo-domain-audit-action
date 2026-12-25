// GEO & Domain Security Audit — core logic (no side effects; fully unit-testable).
"use strict";

export const ACTION_VERSION = "1.0.0";
export const COMMENT_MARKER = "<!-- geo-domain-audit-action -->";

export const ENDPOINTS = {
  geoDirect: "https://geo-seo-audit-api.minjae-nova.workers.dev",
  emailDirect: "https://domain-audit-api.minjae-nova.workers.dev",
  geoRapidHost: "geo-and-ai-search-readiness-audit.p.rapidapi.com",
  emailRapidHost: "email-deliverability-and-domain-audit.p.rapidapi.com",
};

export const LINKS = {
  rapidGeo: "https://rapidapi.com/minjaenova/api/geo-and-ai-search-readiness-audit",
  rapidEmail: "https://rapidapi.com/minjaenova/api/email-deliverability-and-domain-audit",
  dataset: "https://vortex4844.gumroad.com/l/tech-saas-intelligence-2026",
  benchmark: "https://github.com/matkang/saas-geo-security-benchmark-2026",
  repo: "https://github.com/matkang/geo-domain-audit-action",
};

// 2026 Global Tech & SaaS Intelligence benchmark (621 companies).
export const BENCHMARK = {
  companies: 621,
  llmsTxtAdoption: 70.4,
  llmsTxtSites: 503,
  dmarcReject: 59.1,
  dmarcEnforced: 95.8,
  spfPass: 37.4,
  geoMedian: 90,
  geoMean: 84.0,
  emailMedian: 82,
  domainMedian: 73,
  mtaSts: 13.0,
};

export const AI_BOTS = ["GPTBot", "ClaudeBot", "PerplexityBot", "Google-Extended"];

export class InputError extends Error {}
export class AuditError extends Error {
  constructor(message, info = {}) {
    super(message);
    this.info = info;
  }
}

/** Read a GitHub Actions input the way @actions/core does (INPUT_<NAME>, spaces -> _). */
export function getInput(env, name, fallback = "") {
  const key = "INPUT_" + name.replace(/ /g, "_").toUpperCase();
  const v = env[key] ?? env[key.replace(/-/g, "_")];
  if (v === undefined || v === null || String(v).trim() === "") return fallback;
  return String(v).trim();
}

export function parseBoolean(value, name, fallback) {
  if (value === undefined || value === null || String(value).trim() === "") return fallback;
  const v = String(value).trim().toLowerCase();
  if (["true", "1", "yes", "on"].includes(v)) return true;
  if (["false", "0", "no", "off"].includes(v)) return false;
  throw new InputError(`Input "${name}" must be true or false (got "${value}").`);
}

export function parseScore(value, name, fallback = 0) {
  if (value === undefined || value === null || String(value).trim() === "") return fallback;
  const n = Number(String(value).trim());
  if (!Number.isFinite(n) || n < 0 || n > 100) {
    throw new InputError(`Input "${name}" must be a number between 0 and 100 (got "${value}").`);
  }
  return n;
}

/**
 * Normalize user input to a bare hostname (optionally with a path kept for GEO page audits).
 * Accepts "stripe.com", "https://stripe.com/docs", "WWW.Stripe.com.".
 */
export function normalizeDomain(raw) {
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
    // Allow IDN via punycode (URL already converts) — reject anything else.
    try {
      host = host; // punycode already applied by URL parser
    } catch {}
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

export function readConfig(env) {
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
    failOnError: parseBoolean(getInput(env, "fail-on-error"), "fail-on-error", true),
  };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function retryDelayMs(res, attempt) {
  const ra = res && res.headers && typeof res.headers.get === "function" ? Number(res.headers.get("retry-after")) : NaN;
  if (Number.isFinite(ra) && ra > 0) return Math.min(ra * 1000, 15000);
  return Math.min(1000 * 2 ** attempt, 8000);
}

/**
 * GET JSON with timeout + retry on network errors, 429 and 5xx.
 */
export async function fetchJson(url, { headers = {}, fetchFn = fetch, timeoutMs = 30000, retries = 2, sleepFn = sleep } = {}) {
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
        redirect: "follow",
      });
    } catch (err) {
      clearTimeout(timer);
      lastErr = new AuditError(`Network error calling ${safeUrl(url)}: ${err && err.name === "AbortError" ? `timed out after ${timeoutMs} ms` : (err && err.message) || err}`, { kind: "network" });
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
    const apiMsg = json && (json.message || (json.error && (json.error.message || json.error)) || json.detail);
    const retryable = res.status === 429 || res.status >= 500;
    lastErr = new AuditError(
      `HTTP ${res.status} from ${safeUrl(url)}${apiMsg ? `: ${String(apiMsg).slice(0, 300)}` : json ? "" : " (non-JSON response)"}`,
      { kind: res.status === 429 ? "rate_limit" : res.status === 401 || res.status === 403 ? "auth" : res.status >= 500 ? "server" : "client", status: res.status },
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

/**
 * Call one audit API. With a RapidAPI key, go through the RapidAPI gateway first and
 * fall back to the public endpoint if the key is rejected, not subscribed, or rate-limited.
 */
export async function callAuditApi({ kind, target, rapidApiKey, fetchFn = fetch, sleepFn = sleep, warn = () => {}, endpoints = ENDPOINTS }) {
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
        retries: 1,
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
        err.info,
      );
    }
    throw new AuditError(`${label} failed: ${err.message}`, err.info || {});
  }
}

function num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

export function extractGeo(json) {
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
    sitemapFound: Boolean(sm.sitemapUrl) && sm.type !== "none" && sm.type !== undefined && sm.type !== null,
    sitemapUrl: sm.sitemapUrl || "",
    sitemapType: sm.type || "",
    recommendations: Array.isArray(json.recommendations) ? json.recommendations : [],
  };
}

export function extractEmail(json) {
  if (!json || typeof json !== "object" || json.success === false) {
    throw new AuditError("Email & domain audit API returned an unsuccessful response.");
  }
  const score = num(json.overallScore);
  if (score === null) throw new AuditError("Email & domain audit API response is missing overallScore.");
  const d = json.deliverability || {};
  const s = json.summary || {};
  const dmarc = d.dmarc || {};
  let policy = s.dmarcPolicy ?? dmarc.policy ?? null;
  if (!dmarc.found && (policy === null || policy === undefined || policy === "")) policy = "missing";
  if (policy === null || policy === undefined || policy === "") policy = dmarc.found ? "unknown" : "missing";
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
    mxProvider: s.mailProvider || (d.mx && d.mx.provider) || "",
    headersScore: num(headers.score ?? s.securityHeadersScore),
    headersGrade: headers.grade || "",
    dnssec: s.dnssecEnabled === true,
    topRisks: Array.isArray(json.topRisks) ? json.topRisks : [],
    fixes: Array.isArray(d.fixes) ? d.fixes : [],
  };
}

/** Evaluate CI gates. Returns { passed, checks: [{name, requirement, actual, ok, enforced}] } */
export function evaluateGates(cfg, geo, email) {
  const checks = [];
  checks.push({
    name: "GEO score",
    requirement: cfg.minGeoScore > 0 ? `>= ${cfg.minGeoScore}` : "not enforced",
    actual: geo ? String(geo.score) : "n/a",
    enforced: cfg.minGeoScore > 0,
    ok: geo ? geo.score >= cfg.minGeoScore : false,
  });
  checks.push({
    name: "Email & domain score",
    requirement: cfg.minEmailScore > 0 ? `>= ${cfg.minEmailScore}` : "not enforced",
    actual: email ? String(email.score) : "n/a",
    enforced: cfg.minEmailScore > 0,
    ok: email ? email.score >= cfg.minEmailScore : false,
  });
  checks.push({
    name: "llms.txt",
    requirement: cfg.requireLlmsTxt ? "required" : "not enforced",
    actual: geo ? (geo.hasLlmsTxt ? "present" : "missing") : "n/a",
    enforced: cfg.requireLlmsTxt,
    ok: geo ? (!cfg.requireLlmsTxt || geo.hasLlmsTxt) : false,
  });
  checks.push({
    name: "DMARC p=reject",
    requirement: cfg.requireDmarcReject ? "required" : "not enforced",
    actual: email ? email.dmarcPolicy : "n/a",
    enforced: cfg.requireDmarcReject,
    ok: email ? (!cfg.requireDmarcReject || email.dmarcPolicy === "reject") : false,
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
