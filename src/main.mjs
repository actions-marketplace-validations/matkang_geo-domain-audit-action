"use strict";
import fs from "node:fs";
import {
  readConfig, callAuditApi, extractGeo, extractEmail, evaluateGates, COMMENT_MARKER, InputError,
} from "./core.mjs";
import { buildReport, buildComment } from "./report.mjs";

const escData = (s) => String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const escProp = (s) => escData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");

export function annotate(kind, message, props = {}) {
  const p = Object.entries(props)
    .filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => `${k}=${escProp(v)}`)
    .join(",");
  process.stdout.write(`::${kind}${p ? " " + p : ""}::${escData(message)}\n`);
}

export function setOutput(name, value, env = process.env) {
  const v = String(value);
  if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, `${name}=${v}\n`);
  else process.stdout.write(`[output] ${name}=${v}\n`);
}

export function appendSummary(md, env = process.env) {
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, md + "\n");
}

async function ghRequest(fetchFn, method, url, token, body) {
  const res = await fetchFn(url, {
    method,
    headers: {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
      "user-agent": "geo-domain-audit-action",
      "x-github-api-version": "2022-11-28",
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch {}
  return { ok: res.ok, status: res.status, json };
}

export function prNumberFromEvent(env = process.env) {
  const name = env.GITHUB_EVENT_NAME || "";
  if (name !== "pull_request" && name !== "pull_request_target") return null;
  if (!env.GITHUB_EVENT_PATH || !fs.existsSync(env.GITHUB_EVENT_PATH)) return null;
  try {
    const ev = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, "utf8"));
    const n = ev.pull_request && ev.pull_request.number ? ev.pull_request.number : ev.number;
    return Number.isInteger(n) ? n : null;
  } catch {
    return null;
  }
}

export async function upsertPrComment({ token, repo, prNumber, body, apiUrl, fetchFn = fetch }) {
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

export async function run(env = process.env, deps = {}) {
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
  const warn = (m) => { warnings.push(m); annotate("warning", m); };
  const errors = [];
  const via = {};
  let geo = null;
  let email = null;

  const [geoRes, emailRes] = await Promise.allSettled([
    callAuditApi({ kind: "geo", target: cfg.domain.geoTarget, rapidApiKey: cfg.rapidApiKey, fetchFn, sleepFn, warn }),
    callAuditApi({ kind: "email", target: cfg.domain.host, rapidApiKey: cfg.rapidApiKey, fetchFn, sleepFn, warn }),
  ]);
  if (geoRes.status === "fulfilled") {
    try { geo = extractGeo(geoRes.value.json); via.geo = geoRes.value.via; } catch (e) { errors.push(e.message); }
  } else errors.push(geoRes.reason && geoRes.reason.message ? geoRes.reason.message : String(geoRes.reason));
  if (emailRes.status === "fulfilled") {
    try { email = extractEmail(emailRes.value.json); via.email = emailRes.value.via; } catch (e) { errors.push(e.message); }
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

  // Human-readable log (strip nothing; markdown renders fine in logs as plain text).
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
          fetchFn,
        });
        if (r.ok) process.stdout.write(`PR comment ${r.action} (#${pr}).\n`);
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
  process.stdout.write(`✅ ${cfg.domain.host}: GEO ${geo.score}/100, email & domain ${email.score}/100 (${email.grade}), llms.txt ${geo.hasLlmsTxt ? "present" : "missing"}, DMARC p=${email.dmarcPolicy}.\n`);
  return 0;
}

const isEntry = typeof require !== "undefined" && typeof module !== "undefined" && require.main === module;
if (isEntry || process.env.GEO_DOMAIN_AUDIT_RUN === "1") {
  run().then(
    (code) => { process.exitCode = code; },
    (err) => {
      annotate("error", `Unexpected error: ${err && err.stack ? err.stack : err}`);
      process.exitCode = 1;
    },
  );
}
