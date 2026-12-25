import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import YAML from "yaml";
import {
  normalizeDomain, parseBoolean, parseScore, readConfig, evaluateGates, extractGeo, extractEmail, COMMENT_MARKER,
} from "../src/core.mjs";
import { buildReport } from "../src/report.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(here, "..");
const bundle = path.join(rootDir, "dist", "action.cjs");

// ---------- action.yml metadata (Marketplace requirements) ----------
const meta = YAML.parse(fs.readFileSync(path.join(rootDir, "action.yml"), "utf8"));

test("action.yml: Marketplace name, branding and runtime", () => {
  assert.equal(meta.name, "GEO & Domain Security Audit");
  assert.equal(meta.branding.icon, "check-circle");
  assert.equal(meta.branding.color, "green");
  assert.equal(meta.runs.using, "node24");
  assert.equal(meta.runs.main, "dist/action.cjs");
  assert.ok(fs.existsSync(bundle), "dist/action.cjs must be committed");
});

test("action.yml: description strictly under 125 characters", () => {
  assert.equal(typeof meta.description, "string");
  assert.ok(meta.description.length < 125, `description is ${meta.description.length} chars`);
  assert.ok(meta.description.length > 20);
});

test("action.yml: required inputs, defaults and outputs", () => {
  const i = meta.inputs;
  assert.equal(i.domain.required, true);
  assert.equal(String(i["min-geo-score"].default), "0");
  assert.equal(String(i["min-email-score"].default), "0");
  assert.equal(String(i["require-llms-txt"].default), "false");
  assert.equal(String(i["require-dmarc-reject"].default), "false");
  assert.equal(String(i["comment-pr"].default), "true");
  assert.equal(i["rapidapi-key"].required, false);
  assert.equal(i["github-token"].default, "${{ github.token }}");
  for (const o of ["geo-score", "email-score", "email-grade", "has-llms-txt", "dmarc-policy", "passed"]) {
    assert.ok(meta.outputs[o], `missing output ${o}`);
  }
});

test("bundle is self-contained (only node: builtins are required)", () => {
  const src = fs.readFileSync(bundle, "utf8");
  const reqs = [...src.matchAll(/require\(["']([^"']+)["']\)/g)].map((m) => m[1]);
  for (const r of reqs) assert.ok(r.startsWith("node:"), `unexpected external require: ${r}`);
});

test("repository contains no workflow files (gh token lacks workflow scope)", () => {
  assert.ok(!fs.existsSync(path.join(rootDir, ".github", "workflows")));
});

// ---------- unit: inputs ----------
test("normalizeDomain accepts bare domains, URLs, uppercase and trailing dots", () => {
  assert.deepEqual(normalizeDomain("stripe.com"), { host: "stripe.com", geoTarget: "stripe.com", hadPath: false });
  assert.equal(normalizeDomain("https://WWW.Stripe.com./").host, "www.stripe.com");
  assert.equal(normalizeDomain("http://stripe.com").host, "stripe.com");
  const p = normalizeDomain("https://stripe.com/docs");
  assert.equal(p.host, "stripe.com");
  assert.equal(p.geoTarget, "https://stripe.com/docs");
  assert.equal(normalizeDomain("münchen.de").host, "xn--mnchen-3ya.de");
});

test("normalizeDomain rejects empty, invalid, IP and internal hosts", () => {
  for (const bad of ["", "   ", "not a domain", "localhost", "127.0.0.1", "http://10.0.0.1", "foo.local", "ftp://stripe.com", "nodots"]) {
    assert.throws(() => normalizeDomain(bad), /domain/i, `should reject ${JSON.stringify(bad)}`);
  }
});

test("boolean and score parsing", () => {
  assert.equal(parseBoolean("TRUE", "x", false), true);
  assert.equal(parseBoolean("no", "x", true), false);
  assert.equal(parseBoolean("", "x", true), true);
  assert.throws(() => parseBoolean("maybe", "x", false), /true or false/);
  assert.equal(parseScore("85", "s"), 85);
  assert.equal(parseScore("", "s", 0), 0);
  assert.throws(() => parseScore("101", "s"), /between 0 and 100/);
  assert.throws(() => parseScore("abc", "s"), /between 0 and 100/);
});

test("readConfig applies defaults and reads GitHub INPUT_ env names", () => {
  const cfg = readConfig({ INPUT_DOMAIN: "stripe.com" });
  assert.equal(cfg.minGeoScore, 0);
  assert.equal(cfg.commentPr, true);
  assert.equal(cfg.requireLlmsTxt, false);
  const cfg2 = readConfig({ INPUT_DOMAIN: "stripe.com", "INPUT_MIN-GEO-SCORE": "80", "INPUT_REQUIRE-DMARC-REJECT": "true", "INPUT_COMMENT-PR": "false" });
  assert.equal(cfg2.minGeoScore, 80);
  assert.equal(cfg2.requireDmarcReject, true);
  assert.equal(cfg2.commentPr, false);
});

// ---------- unit: gates & extraction ----------
const geoOk = { score: 90, hasLlmsTxt: true };
const emailOk = { score: 81, dmarcPolicy: "reject" };
const baseCfg = { minGeoScore: 0, minEmailScore: 0, requireLlmsTxt: false, requireDmarcReject: false };

test("gates: defaults pass", () => {
  assert.equal(evaluateGates(baseCfg, geoOk, emailOk).passed, true);
});

test("gates: thresholds and requirements fail correctly", () => {
  assert.equal(evaluateGates({ ...baseCfg, minGeoScore: 91 }, geoOk, emailOk).passed, false);
  assert.equal(evaluateGates({ ...baseCfg, minGeoScore: 90 }, geoOk, emailOk).passed, true);
  assert.equal(evaluateGates({ ...baseCfg, minEmailScore: 82 }, geoOk, emailOk).passed, false);
  assert.equal(evaluateGates({ ...baseCfg, requireLlmsTxt: true }, { ...geoOk, hasLlmsTxt: false }, emailOk).passed, false);
  const g = evaluateGates({ ...baseCfg, requireDmarcReject: true }, geoOk, { ...emailOk, dmarcPolicy: "quarantine" });
  assert.equal(g.passed, false);
  assert.match(g.failures[0], /quarantine/);
  assert.equal(evaluateGates(baseCfg, null, emailOk).passed, false);
});

test("extractEmail maps missing DMARC to 'missing'", () => {
  const e = extractEmail({ success: true, overallScore: 40, overallGrade: "F", summary: { dmarcPolicy: null }, deliverability: { dmarc: { found: false } } });
  assert.equal(e.dmarcPolicy, "missing");
  assert.throws(() => extractEmail({ success: false }), /unsuccessful/);
  assert.throws(() => extractGeo({ success: true }), /geoScore/);
});

test("report includes benchmark figures and funnel links", () => {
  const cfg = { ...baseCfg, domain: { host: "example.com" } };
  const geo = { score: 90, grade: "A", hasLlmsTxt: true, bots: {}, breakdown: {}, jsonLdTypes: [], recommendations: [] };
  const email = { score: 81, grade: "B+", dmarcPolicy: "reject", spfStatus: "warn", dkimSelectors: [], topRisks: [], fixes: [] };
  const md = buildReport({ cfg, geo, email, gates: evaluateGates(cfg, geo, email), errors: [] });
  for (const s of ["70.4%", "59.1%", "median 90", "rapidapi.com/minjaenova/api/geo-and-ai-search-readiness-audit", "rapidapi.com/minjaenova/api/email-deliverability-and-domain-audit", "vortex4844.gumroad.com/l/tech-saas-intelligence-2026"]) {
    assert.ok(md.includes(s), `report missing ${s}`);
  }
});

// ---------- integration: mock APIs ----------
const geoPayload = (over = {}) => ({
  success: true, geoScore: 90, grade: "A", finalUrl: "https://example.com/",
  breakdown: { aiCrawlability: { score: 87, grade: "A-" }, llmsTxtReadiness: { score: 90, grade: "A" }, structuredData: { score: 90, grade: "A" }, technicalSeo: { score: 92, grade: "A" } },
  recommendations: [{ priority: "low", issue: "Example issue", fix: "Example fix" }],
  aiCrawlers: {
    robotsTxt: { found: true },
    crawlers: ["GPTBot", "ClaudeBot", "PerplexityBot", "Google-Extended"].map((bot) => ({ bot, access: "allowed" })),
    llmsTxt: { exists: true, url: "https://example.com/llms.txt", linkCount: 12 },
    llmsFullTxt: { exists: false },
  },
  structuredData: { structuredData: { types: ["Organization"] } },
  sitemap: { sitemapUrl: "https://example.com/sitemap.xml", type: "urlset" },
  ...over,
});
const emailPayload = (over = {}) => ({
  success: true, domain: "example.com", overallScore: 81, overallGrade: "B+",
  summary: { mailProvider: "Google Workspace", spfStatus: "warn", dmarcPolicy: "reject", dkimSelectorsFound: ["google"], dnssecEnabled: false, securityHeadersScore: 85 },
  topRisks: [],
  deliverability: { dmarc: { found: true, policy: "reject", pct: 100 }, spf: { found: true, status: "warn", all: "~all", dnsLookupCount: { total: 7 } }, bimi: { found: false }, mtaSts: { found: false }, tlsRpt: { found: false }, score: 79, grade: "B", fixes: [] },
  securityHeaders: { score: 85, grade: "A-" },
  ...over,
});

function startMock(handler) {
  return new Promise((resolve) => {
    const calls = [];
    const server = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        calls.push({ method: req.method, url: req.url, headers: req.headers, body });
        handler(req, res, body, calls);
      });
    });
    server.listen(0, "127.0.0.1", () => resolve({ server, calls, url: `http://127.0.0.1:${server.address().port}` }));
  });
}
const json = (res, status, obj, headers = {}) => {
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(JSON.stringify(obj));
};

function runAction(env) {
  return new Promise((resolve) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gda-"));
    const out = path.join(dir, "out");
    const sum = path.join(dir, "sum");
    fs.writeFileSync(out, "");
    fs.writeFileSync(sum, "");
    const child = spawn(process.execPath, [bundle], {
      env: { PATH: process.env.PATH, GITHUB_OUTPUT: out, GITHUB_STEP_SUMMARY: sum, ...env },
    });
    let stdout = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stdout += d));
    child.on("close", (code) => {
      const outputs = Object.fromEntries(fs.readFileSync(out, "utf8").trim().split("\n").filter(Boolean).map((l) => l.split(/=(.*)/s).slice(0, 2)));
      resolve({ code, stdout, outputs, summary: fs.readFileSync(sum, "utf8") });
    });
  });
}

async function withMocks(geoHandler, emailHandler, fn, extra = {}) {
  const geo = await startMock(geoHandler);
  const email = await startMock(emailHandler);
  try {
    return await fn({ GEO_AUDIT_API_BASE: geo.url, DOMAIN_AUDIT_API_BASE: email.url, RAPIDAPI_GEO_BASE: geo.url, RAPIDAPI_EMAIL_BASE: email.url, ...extra }, { geo, email });
  } finally {
    geo.server.close();
    email.server.close();
  }
}
const okGeo = (req, res) => json(res, 200, geoPayload());
const okEmail = (req, res) => json(res, 200, emailPayload());

test("integration: mock APIs, default gates pass, outputs and summary written", async () => {
  await withMocks(okGeo, okEmail, async (env, m) => {
    const r = await runAction({ ...env, INPUT_DOMAIN: "example.com" });
    assert.equal(r.code, 0, r.stdout);
    assert.deepEqual(r.outputs, { "geo-score": "90", "email-score": "81", "email-grade": "B+", "has-llms-txt": "true", "dmarc-policy": "reject", passed: "true" });
    assert.match(r.summary, /GEO & Domain Security Audit — `example.com`/);
    assert.match(r.summary, /GPTBot \| ✅ allowed/);
    assert.ok(m.geo.calls[0].url.startsWith("/v1/geo-audit?url=example.com"));
    assert.ok(m.email.calls[0].url.startsWith("/v1/audit?domain=example.com"));
  });
});

test("integration: URL with path sends page to GEO API and host to email API", async () => {
  await withMocks(okGeo, okEmail, async (env, m) => {
    const r = await runAction({ ...env, INPUT_DOMAIN: "https://example.com/pricing" });
    assert.equal(r.code, 0, r.stdout);
    assert.equal(m.geo.calls[0].url, "/v1/geo-audit?url=" + encodeURIComponent("https://example.com/pricing"));
    assert.equal(m.email.calls[0].url, "/v1/audit?domain=example.com");
  });
});

test("integration: min-geo-score gate fails the build", async () => {
  await withMocks(okGeo, okEmail, async (env) => {
    const r = await runAction({ ...env, INPUT_DOMAIN: "example.com", "INPUT_MIN-GEO-SCORE": "95" });
    assert.equal(r.code, 1);
    assert.equal(r.outputs.passed, "false");
    assert.equal(r.outputs["geo-score"], "90");
    assert.match(r.stdout, /::error::.*below min-geo-score 95/);
    assert.match(r.summary, /Gate failed/);
  });
});

test("integration: min-email-score, require-llms-txt and require-dmarc-reject gates", async () => {
  const geoNoLlms = (req, res) => json(res, 200, geoPayload({ aiCrawlers: { ...geoPayload().aiCrawlers, llmsTxt: { exists: false } } }));
  const emailQuar = (req, res) => json(res, 200, emailPayload({ summary: { ...emailPayload().summary, dmarcPolicy: "quarantine" }, deliverability: { ...emailPayload().deliverability, dmarc: { found: true, policy: "quarantine" } } }));
  await withMocks(geoNoLlms, emailQuar, async (env) => {
    let r = await runAction({ ...env, INPUT_DOMAIN: "example.com" });
    assert.equal(r.code, 0, "unenforced requirements must not fail");
    assert.equal(r.outputs["has-llms-txt"], "false");
    assert.equal(r.outputs["dmarc-policy"], "quarantine");
    r = await runAction({ ...env, INPUT_DOMAIN: "example.com", "INPUT_REQUIRE-LLMS-TXT": "true" });
    assert.equal(r.code, 1);
    r = await runAction({ ...env, INPUT_DOMAIN: "example.com", "INPUT_REQUIRE-DMARC-REJECT": "true" });
    assert.equal(r.code, 1);
    r = await runAction({ ...env, INPUT_DOMAIN: "example.com", "INPUT_MIN-EMAIL-SCORE": "80" });
    assert.equal(r.code, 0);
    r = await runAction({ ...env, INPUT_DOMAIN: "example.com", "INPUT_MIN-EMAIL-SCORE": "90" });
    assert.equal(r.code, 1);
  });
});

test("integration: invalid inputs fail with a clear error", async () => {
  let r = await runAction({ INPUT_DOMAIN: "" });
  assert.equal(r.code, 1);
  assert.match(r.stdout, /domain.*required/);
  r = await runAction({ INPUT_DOMAIN: "example.com", "INPUT_MIN-GEO-SCORE": "high" });
  assert.equal(r.code, 1);
  r = await runAction({ INPUT_DOMAIN: "example.com", "INPUT_REQUIRE-LLMS-TXT": "sometimes" });
  assert.equal(r.code, 1);
});

test("integration: rapidapi-key routes through RapidAPI headers", async () => {
  const seen = [];
  const geo = (req, res) => { seen.push(req.headers); json(res, 200, geoPayload()); };
  const email = (req, res) => { seen.push(req.headers); json(res, 200, emailPayload()); };
  await withMocks(geo, email, async (env) => {
    const r = await runAction({ ...env, INPUT_DOMAIN: "example.com", "INPUT_RAPIDAPI-KEY": "test-key-123" });
    assert.equal(r.code, 0, r.stdout);
    assert.equal(seen.length, 2);
    for (const h of seen) assert.equal(h["x-rapidapi-key"], "test-key-123");
    assert.deepEqual(seen.map((h) => h["x-rapidapi-host"]).sort(), ["email-deliverability-and-domain-audit.p.rapidapi.com", "geo-and-ai-search-readiness-audit.p.rapidapi.com"]);
    assert.match(r.summary, /GEO via rapidapi/);
    assert.ok(!r.stdout.includes("test-key-123"), "key must never be printed");
  });
});

test("integration: rejected RapidAPI key falls back to public endpoint with a warning", async () => {
  const handler = (payload) => (req, res) => {
    if (req.headers["x-rapidapi-key"]) return json(res, 401, { message: "Invalid API key." });
    return json(res, 200, payload);
  };
  // Both RapidAPI and direct bases point at the same mock; the mock distinguishes by header.
  await withMocks(handler(geoPayload()), handler(emailPayload()), async (env) => {
    const r = await runAction({ ...env, INPUT_DOMAIN: "example.com", "INPUT_RAPIDAPI-KEY": "bad" });
    assert.equal(r.code, 0, r.stdout);
    assert.match(r.stdout, /::warning::.*RapidAPI key was rejected.*Falling back/);
    assert.match(r.summary, /GEO via public/);
    assert.equal(r.outputs.passed, "true");
  });
});

test("integration: RapidAPI 429 quota falls back to public endpoint", async () => {
  const handler = (payload) => (req, res) => {
    if (req.headers["x-rapidapi-key"]) return json(res, 429, { message: "You have exceeded the rate limit per second" });
    return json(res, 200, payload);
  };
  await withMocks(handler(geoPayload()), handler(emailPayload()), async (env) => {
    const r = await runAction({ ...env, INPUT_DOMAIN: "example.com", "INPUT_RAPIDAPI-KEY": "quota" });
    assert.equal(r.code, 0, r.stdout);
    assert.match(r.stdout, /quota or rate limit reached/);
  });
});

test("integration: public 429 is retried, then reported with RapidAPI guidance", async () => {
  let hits = 0;
  const geo = (req, res) => { hits++; json(res, 429, { error: { message: "rate limited" } }, { "retry-after": "0" }); };
  await withMocks(geo, okEmail, async (env) => {
    const r = await runAction({ ...env, INPUT_DOMAIN: "example.com" });
    assert.equal(r.code, 1);
    assert.equal(hits, 3, "initial call + 2 retries");
    assert.match(r.stdout, /rate-limited \(HTTP 429\).*rapidapi-key/);
    assert.equal(r.outputs.passed, "false");
    assert.equal(r.outputs["email-score"], "81", "successful side still reported");
    const soft = await runAction({ ...env, INPUT_DOMAIN: "example.com", "INPUT_FAIL-ON-ERROR": "false" });
    assert.equal(soft.code, 0);
    assert.equal(soft.outputs.passed, "false");
  });
});

test("integration: transient 503 recovers on retry", async () => {
  let hits = 0;
  const geo = (req, res) => { hits++; if (hits === 1) return json(res, 503, { error: "busy" }); return json(res, 200, geoPayload()); };
  await withMocks(geo, okEmail, async (env) => {
    const r = await runAction({ ...env, INPUT_DOMAIN: "example.com" });
    assert.equal(r.code, 0, r.stdout);
    assert.equal(hits, 2);
  });
});

test("integration: API 400 (invalid domain) fails cleanly", async () => {
  const bad = (req, res) => json(res, 400, { success: false, error: { code: "SSRF_BLOCKED", message: "blocked" } });
  await withMocks(bad, okEmail, async (env) => {
    const r = await runAction({ ...env, INPUT_DOMAIN: "example.com" });
    assert.equal(r.code, 1);
    assert.match(r.stdout, /HTTP 400.*blocked/);
  });
});

// ---------- PR comments ----------
function prEventFile() {
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "gda-ev-")), "event.json");
  fs.writeFileSync(f, JSON.stringify({ pull_request: { number: 7 }, number: 7 }));
  return f;
}

test("integration: creates a sticky PR comment on pull_request", async () => {
  const gh = await startMock((req, res) => {
    if (req.method === "GET") return json(res, 200, [{ id: 1, body: "unrelated" }]);
    return json(res, 201, { id: 99 });
  });
  try {
    await withMocks(okGeo, okEmail, async (env) => {
      const r = await runAction({ ...env, INPUT_DOMAIN: "example.com", GITHUB_EVENT_NAME: "pull_request", GITHUB_EVENT_PATH: prEventFile(), GITHUB_REPOSITORY: "acme/site", "INPUT_GITHUB-TOKEN": "tok", GITHUB_API_URL: gh.url });
      assert.equal(r.code, 0, r.stdout);
      const post = gh.calls.find((c) => c.method === "POST");
      assert.ok(post, "should create comment");
      assert.equal(post.url, "/repos/acme/site/issues/7/comments");
      assert.ok(JSON.parse(post.body).body.startsWith(COMMENT_MARKER));
      assert.equal(post.headers.authorization, "Bearer tok");
      assert.match(r.stdout, /PR comment created/);
    });
  } finally { gh.server.close(); }
});

test("integration: updates the existing sticky PR comment instead of duplicating", async () => {
  const gh = await startMock((req, res) => {
    if (req.method === "GET") return json(res, 200, [{ id: 5, body: "other" }, { id: 42, body: COMMENT_MARKER + "\nold" }]);
    return json(res, 200, { id: 42 });
  });
  try {
    await withMocks(okGeo, okEmail, async (env) => {
      const r = await runAction({ ...env, INPUT_DOMAIN: "example.com", "INPUT_MIN-GEO-SCORE": "99", GITHUB_EVENT_NAME: "pull_request", GITHUB_EVENT_PATH: prEventFile(), GITHUB_REPOSITORY: "acme/site", "INPUT_GITHUB-TOKEN": "tok", GITHUB_API_URL: gh.url });
      assert.equal(r.code, 1, "gate failure still comments");
      const patch = gh.calls.find((c) => c.method === "PATCH");
      assert.ok(patch, "should update comment");
      assert.equal(patch.url, "/repos/acme/site/issues/comments/42");
      assert.match(JSON.parse(patch.body).body, /Gate failed/);
      assert.ok(!gh.calls.some((c) => c.method === "POST"));
    });
  } finally { gh.server.close(); }
});

test("integration: comment-pr=false, non-PR events, and missing permission are handled", async () => {
  const gh = await startMock((req, res) => json(res, 403, { message: "Resource not accessible by integration" }));
  try {
    await withMocks(okGeo, okEmail, async (env) => {
      let r = await runAction({ ...env, INPUT_DOMAIN: "example.com", "INPUT_COMMENT-PR": "false", GITHUB_EVENT_NAME: "pull_request", GITHUB_EVENT_PATH: prEventFile(), GITHUB_REPOSITORY: "acme/site", "INPUT_GITHUB-TOKEN": "tok", GITHUB_API_URL: gh.url });
      assert.equal(r.code, 0);
      r = await runAction({ ...env, INPUT_DOMAIN: "example.com", GITHUB_EVENT_NAME: "push", GITHUB_REPOSITORY: "acme/site", "INPUT_GITHUB-TOKEN": "tok", GITHUB_API_URL: gh.url });
      assert.equal(r.code, 0);
      assert.equal(gh.calls.length, 0);
      r = await runAction({ ...env, INPUT_DOMAIN: "example.com", GITHUB_EVENT_NAME: "pull_request", GITHUB_EVENT_PATH: prEventFile(), GITHUB_REPOSITORY: "acme/site", "INPUT_GITHUB-TOKEN": "tok", GITHUB_API_URL: gh.url });
      assert.equal(r.code, 0, "comment permission failure must not fail the audit");
      assert.match(r.stdout, /::warning::Could not post PR comment.*403/);
    });
  } finally { gh.server.close(); }
});

// ---------- live smoke ----------
test("live smoke: stripe.com via public endpoints", { timeout: 120000 }, async (t) => {
  if (process.env.SKIP_LIVE === "1") return t.skip("SKIP_LIVE=1");
  const r = await runAction({ INPUT_DOMAIN: "stripe.com", "INPUT_MIN-GEO-SCORE": "50", "INPUT_REQUIRE-DMARC-REJECT": "true" });
  console.log(r.stdout);
  console.log("outputs:", JSON.stringify(r.outputs));
  assert.equal(r.code, 0, r.stdout);
  assert.ok(Number(r.outputs["geo-score"]) > 0);
  assert.ok(Number(r.outputs["email-score"]) > 0);
  assert.equal(r.outputs["dmarc-policy"], "reject");
  assert.equal(r.outputs["has-llms-txt"], "true");
  assert.equal(r.outputs.passed, "true");
  assert.match(r.summary, /2026 SaaS benchmark \(621 companies\)/);
});
