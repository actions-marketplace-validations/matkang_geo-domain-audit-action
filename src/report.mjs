"use strict";
import { BENCHMARK, LINKS, COMMENT_MARKER, AI_BOTS, ACTION_VERSION } from "./core.mjs";

const esc = (v) => String(v ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const yn = (b) => (b ? "✅ yes" : "❌ no");
const accessIcon = (a) => (a === "allowed" ? "✅ allowed" : a === "partial" ? "⚠️ partial" : a === "blocked" ? "❌ blocked" : "❔ " + esc(a));

function statusIcon(passed, errored) {
  if (errored) return "⚠️";
  return passed ? "✅" : "❌";
}

function compare(value, bench, higherIsBetter = true) {
  if (value === null || value === undefined) return "—";
  if (value > bench) return higherIsBetter ? "above median" : "above";
  if (value === bench) return "at median";
  return "below median";
}

export function buildReport({ cfg, geo, email, gates, errors = [], via = {}, compact = false }) {
  const host = cfg.domain.host;
  const errored = errors.length > 0;
  const lines = [];
  const title = `## ${statusIcon(gates.passed, errored)} GEO & Domain Security Audit — \`${esc(host)}\``;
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
    lines.push(`| GEO / AI-search score | **${geo.score}/100**${geo.grade ? " (" + esc(geo.grade) + ")" : ""} | median ${BENCHMARK.geoMedian} · ${compare(geo.score, BENCHMARK.geoMedian)} |`);
    lines.push(`| llms.txt | ${yn(geo.hasLlmsTxt)} | ${BENCHMARK.llmsTxtAdoption}% of audited sites publish one |`);
  }
  if (email) {
    lines.push(`| Email & domain security score | **${email.score}/100**${email.grade ? " (" + esc(email.grade) + ")" : ""} | combined domain median ${BENCHMARK.domainMedian} |`);
    const pol = email.dmarcPolicy;
    lines.push(`| DMARC policy | ${pol === "reject" ? "✅" : pol === "quarantine" ? "⚠️" : "❌"} \`p=${esc(pol)}\` | ${BENCHMARK.dmarcReject}% enforce \`p=reject\` · ${BENCHMARK.dmarcEnforced}% enforcing |`);
    lines.push(`| SPF | ${email.spfStatus === "pass" ? "✅" : email.spfStatus === "fail" ? "❌" : "⚠️"} ${esc(email.spfStatus)}${email.spfAll ? " (\`" + esc(email.spfAll) + "\`)" : ""} | ${BENCHMARK.spfPass}% pass SPF evaluation |`);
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
      for (const k of Object.keys(labels)) if (bd[k]) lines.push(`| ${labels[k]} | ${bd[k].score ?? "—"} | ${esc(bd[k].grade)} |`);
      lines.push("");
      lines.push(`- JSON-LD types: ${geo.jsonLdTypes.length ? geo.jsonLdTypes.map((t) => "\`" + esc(t) + "\`").join(", ") : "none detected"}`);
      lines.push(`- XML sitemap: ${geo.sitemapFound ? "✅ " + esc(geo.sitemapUrl || geo.sitemapType) : "❌ not found"}`);
      lines.push(`- llms-full.txt: ${geo.hasLlmsFullTxt ? "✅ present" : "— not present"}`);
      lines.push("");
    }
  }

  if (email && !compact) {
    lines.push("### Email authentication & transport", "");
    lines.push("| Check | Result |", "|---|---|");
    lines.push(`| Mail provider (MX) | ${esc(email.mxProvider || "—")} |`);
    lines.push(`| DKIM selectors found | ${email.dkimSelectors.length ? email.dkimSelectors.map((s) => "\`" + esc(s) + "\`").join(", ") : "none of the probed selectors"} |`);
    lines.push(`| SPF DNS lookups | ${email.spfLookups ?? "—"} / 10 |`);
    lines.push(`| MTA-STS | ${yn(email.mtaSts)} |`);
    lines.push(`| TLS-RPT | ${yn(email.tlsRpt)} |`);
    lines.push(`| BIMI | ${yn(email.bimi)} |`);
    lines.push(`| HTTP security headers | ${email.headersScore ?? "—"}${email.headersGrade ? "/100 (" + esc(email.headersGrade) + ")" : ""} |`);
    lines.push(`| DNSSEC | ${yn(email.dnssec)} |`);
    lines.push("");
  }

  lines.push("### CI gates", "");
  lines.push("| Gate | Requirement | Actual | Result |", "|---|---|---|---|");
  for (const c of gates.checks) {
    const res = !c.enforced ? "➖ skipped" : c.ok ? "✅ pass" : "❌ fail";
    lines.push(`| ${esc(c.name)} | ${esc(c.requirement)} | ${esc(c.actual)} | ${res} |`);
  }
  lines.push("");

  if (!compact) {
    const fixes = [];
    if (geo) for (const r of geo.recommendations) if (r && r.priority !== "info") fixes.push({ severity: r.priority || "", text: r.issue ? r.issue + (r.fix ? " " + r.fix : "") : r.fix || "" });
    if (email) for (const r of email.topRisks) fixes.push({ severity: r.severity || "", text: r.message || "" });
    const order = { critical: 0, high: 1, medium: 2, low: 3 };
    fixes.sort((a, b) => (order[a.severity] ?? 4) - (order[b.severity] ?? 4));
    const seen = new Set();
    const top = fixes.filter((f) => f.text && !seen.has(f.text) && seen.add(f.text)).slice(0, 5);
    if (top.length) {
      lines.push("### Top recommended fixes", "");
      for (const f of top) lines.push(`- **${esc(f.severity || "note")}** — ${esc(f.text)}`);
      lines.push("");
    }
  }

  const viaText = [via.geo ? `GEO via ${via.geo}` : "", via.email ? `email via ${via.email}` : ""].filter(Boolean).join(" · ");
  lines.push(
    "---",
    `<sub>Powered by [GEO & AI-Search Readiness Audit API](${LINKS.rapidGeo}) · [Email Deliverability & Domain Audit API](${LINKS.rapidEmail}) · [Full 621-company benchmark dataset ($29)](${LINKS.dataset}) · [open benchmark on GitHub](${LINKS.benchmark})${viaText ? " · " + viaText : ""} · geo-domain-audit-action v${ACTION_VERSION}</sub>`,
  );
  return lines.join("\n") + "\n";
}

export function buildComment(args) {
  return COMMENT_MARKER + "\n" + buildReport({ ...args, compact: false });
}
