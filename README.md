# GEO & Domain Security Audit — GitHub Action

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Catch silent **SEO / GEO (AI-search) and email-deliverability regressions** on every production deploy, pull request, or weekly schedule — before they cost you traffic or land your mail in spam.

```yaml
- uses: matkang/geo-domain-audit-action@v1
  with:
    domain: stripe.com
```

The action audits your live domain through two production APIs and compares the result with the **2026 SaaS benchmark of 621 companies**:

| Check | What is measured | 2026 SaaS benchmark |
|---|---|---|
| GEO / AI-search readiness | `robots.txt` access for GPTBot, ClaudeBot, PerplexityBot, Google-Extended (15 crawlers total), `llms.txt` / `llms-full.txt`, JSON-LD structured data, sitemap, technical SEO → 0–100 GEO score | median GEO score **90** |
| `llms.txt` | Present and valid Markdown | **70.4%** of audited sites |
| Email & domain security | DMARC policy, SPF validity and RFC 7208 lookup count, DKIM selectors, BIMI, MTA-STS, TLS-RPT, DNSSEC, HTTP security headers → 0–100 score and grade | combined median **73** |
| DMARC enforcement | `p=reject` / `quarantine` / `none` / missing | **59.1%** enforce `p=reject` |

## Usage

### Pull request gate with sticky comment

```yaml
name: GEO & domain security
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write   # only needed for the sticky PR comment

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: matkang/geo-domain-audit-action@v1
        with:
          domain: example.com
          min-geo-score: 80
          min-email-score: 70
          require-llms-txt: true
          require-dmarc-reject: true
```

### Weekly regression watch (scheduled)

```yaml
name: Weekly domain audit
on:
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: matkang/geo-domain-audit-action@v1
        with:
          domain: example.com
          min-geo-score: 75
          rapidapi-key: ${{ secrets.RAPIDAPI_KEY }}   # optional, for higher limits
```

### Use the outputs in later steps

```yaml
      - id: audit
        uses: matkang/geo-domain-audit-action@v1
        with:
          domain: example.com
      - run: echo "GEO=${{ steps.audit.outputs.geo-score }} DMARC=${{ steps.audit.outputs.dmarc-policy }}"
```

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `domain` | yes | — | Domain or URL to audit, e.g. `stripe.com` or `https://stripe.com/docs` (a path audits that page for GEO; email checks always use the host). |
| `min-geo-score` | no | `0` | Fail the job if the GEO score (0–100) is below this value. `0` disables the gate. |
| `min-email-score` | no | `0` | Fail the job if the email & domain security score (0–100) is below this value. |
| `require-llms-txt` | no | `false` | Fail the job if no valid `llms.txt` is served. |
| `require-dmarc-reject` | no | `false` | Fail the job if the DMARC policy is not `p=reject`. |
| `rapidapi-key` | no | `''` | Optional RapidAPI key. Routes requests through the RapidAPI gateway for higher quotas; if the key is rejected, not subscribed, or rate-limited, the action warns and falls back to the public endpoints. |
| `comment-pr` | no | `true` | Post or update one sticky PR comment (marker `<!-- geo-domain-audit-action -->`) on `pull_request` events. |
| `github-token` | no | `${{ github.token }}` | Token for the PR comment. Needs `pull-requests: write`. A missing permission only produces a warning. |
| `fail-on-error` | no | `true` | Fail the job if an audit API cannot be reached. Set `false` to report API outages as warnings (`passed=false`). |

## Outputs

| Output | Description |
|---|---|
| `geo-score` | GEO / AI-search readiness score, 0–100 |
| `email-score` | Email deliverability & domain security score, 0–100 |
| `email-grade` | Letter grade for the email & domain score (e.g. `B+`) |
| `has-llms-txt` | `true` if a valid `llms.txt` is served |
| `dmarc-policy` | `reject`, `quarantine`, `none`, or `missing` |
| `passed` | `true` if every configured gate passed and both audits completed |

## Job summary

Each run writes a Markdown report to the GitHub Step Summary: scores against the 621-company benchmark, AI crawler access, GEO breakdown, JSON-LD types, sitemap, SPF/DKIM/MTA-STS/TLS-RPT/BIMI, security headers, gate results, and the top recommended fixes.

## Rate limits and high-volume use

Without `rapidapi-key`, the action uses the public API endpoints, which is enough for typical CI usage (responses are cached for a few minutes). Transient errors and HTTP 429/5xx responses are retried with backoff. For organizations auditing many domains or running very frequent jobs, subscribe on RapidAPI and pass the key:

- [GEO & AI-Search Readiness Audit API on RapidAPI](https://rapidapi.com/minjaenova/api/geo-and-ai-search-readiness-audit)
- [Email Deliverability & Domain Audit API on RapidAPI](https://rapidapi.com/minjaenova/api/email-deliverability-and-domain-audit)

## Data and privacy

The action sends only the `domain` value to the audit APIs over HTTPS. It does not read repository contents, and the RapidAPI key is never printed to logs.

## Related

- [2026 SaaS GEO & security benchmark (open report + free 50-company sample)](https://github.com/matkang/saas-geo-security-benchmark-2026)
- [Full 621-company 2026 Global Tech & SaaS Intelligence dataset](https://vortex4844.gumroad.com/l/tech-saas-intelligence-2026)

## Development

```bash
npm install
npm test        # builds dist/action.cjs, runs unit + mock integration tests + live stripe.com smoke
```

Set `SKIP_LIVE=1` to skip the live network smoke test. `dist/action.cjs` is a self-contained bundle, so runners never run `npm install`.

## License

[MIT](LICENSE)
