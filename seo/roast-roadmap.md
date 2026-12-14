# SEO Roast Roadmap: sessfork.tidyuse.com (2026-12-14)

Verdict: Empty SSR `<h1>`, missing `canonical`/`sitemap.xml`/`llms.txt`/JSON-LD, Cloudflare default comment-only `robots.txt`, and no GSC sitemap registration kept `sessfork.tidyuse.com` invisible to Google and AI search (`0` impressions).

| # | Tier | Issue | Revenue / Growth impact | Fix | Owner | Status |
|---|---|---|---|---|---|---|
| 1 | FATAL | SSR `<h1 class="hero-title" data-i18n="heroTitle"></h1>` and hero `<p>` were empty until JS ran | Non-JS AI crawlers saw empty H1 and missed the core value proposition | Pre-populate English default copy inside SSR `<h1>` and `<p>` in `docs/index.html` | agent | shipped |
| 2 | FATAL | Missing `canonical`, `SoftwareApplication` JSON-LD, `robots.txt` (Cloudflare managed fallback), `sitemap.xml` (404), `llms.txt` (404), and GSC sitemap submission | 0 Google impressions and 0 AI citations | Ship `docs/robots.txt`, `docs/sitemap.xml`, `docs/llms.txt`, `docs/404.html`, IndexNow key, and `canonical` + JSON-LD; update `scripts/deploy_site.sh`, deploy, submit sitemap to GSC + IndexNow | agent | shipped |
| 3 | COMPOUNDING | Single landing page (`docs/index.html`) without dedicated developer long-tail pages (Playwright auth cookies, MCP headless Chrome without focus theft) | Limits search entry points to branded queries only | Add 2–3 high-intent guide/docs routes (`/docs/playwright-auth-without-focus-theft/`, `/docs/mcp-browser-session-forking/`) linked from home and `sitemap.xml` | founder + agent | next |

## Fluff (ignore until rows above ship)
- Open Graph social preview PNG (`og:image`) refinement for `sessfork.tidyuse.com`.
