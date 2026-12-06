"""Regression & adversarial tests for pure-browser IDOR Quick-Check engine."""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXT_DIR = ROOT / "extension"


class IdorEngineTests(unittest.TestCase):
    def test_idor_engine_logic_and_report_sanitization(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")

        engine_js = EXT_DIR / "idor_engine.js"
        popup_js = EXT_DIR / "popup.js"
        subprocess.run([node, "--check", str(engine_js)], check=True)
        subprocess.run([node, "--check", str(popup_js)], check=True)

        harness = r"""
const assert = require("assert");
const { webcrypto } = require("crypto");
if (!global.crypto) {
  global.crypto = webcrypto;
}
const eng = require(process.argv[1]);

(async () => {
  // 1. Candidate filtering & safety guards
  const rawUrls = [
    "https://evil.example/api/steal",
    "https://abc.supabase.co/rest/v1/invoices?select=*",
    "https://app.acme.test/api/auth/logout",
    "https://app.acme.test/api/user/delete",
    "https://app.acme.test/api/verify-email?token=123",
    "https://app.acme.test/_next/static/chunks/main.js",
    "https://app.acme.test/api/invoices/inv_99123?org_id=11111111-1111-4111-8111-111111111111",
    "https://app.acme.test/api/health",
  ];
  const selected = eng.selectCandidateEndpoints(
    rawUrls,
    "https://app.acme.test/dashboard",
    "https://app.acme.test",
    ["/api/orgs/export", "https://other.domain/skip"]
  );
  assert.deepStrictEqual(selected.supabaseAdvisories, [
    "https://abc.supabase.co/rest/v1/invoices",
  ]);
  assert.strictEqual(selected.endpoints.includes("https://evil.example/api/steal"), false);
  assert.strictEqual(selected.endpoints.includes("https://app.acme.test/api/auth/logout"), false);
  assert.strictEqual(selected.endpoints.includes("https://app.acme.test/api/user/delete"), false);
  assert.strictEqual(selected.endpoints.includes("https://app.acme.test/api/verify-email?token=123"), false);
  assert.strictEqual(selected.endpoints.includes("https://app.acme.test/_next/static/chunks/main.js"), false);
  assert.strictEqual(selected.endpoints[0], "https://app.acme.test/api/orgs/export");
  assert.strictEqual(selected.endpoints[1].startsWith("https://app.acme.test/api/invoices/"), true);

  // 2. Zero-PII summarization (raw emails, JWTs, Stripe keys must never persist in snapshot)
  const salt = eng.generateSnapshotSalt();
  assert.strictEqual(salt.length, 32);
  const secretEmail = "alice-secret@acme-tenant-a.test";
  const secretJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEifQ.sig123456";
  const secretKey = "sk_live_demoTestKey0000000001";
  const baseBody = JSON.stringify({
    invoiceId: "11111111-2222-4333-8444-555555555555",
    org_id: "org_alpha_99",
    ownerEmail: secretEmail,
    token: secretJwt,
    stripeKey: secretKey,
  });

  const snapA = await eng.summarizeResponseForSnapshot(
    {
      url: "https://app.acme.test/api/invoices/inv_99123",
      status: 200,
      redirected: false,
      finalUrl: "https://app.acme.test/api/invoices/inv_99123",
      contentType: "application/json",
      bodyText: baseBody,
      authMode: "cookie",
    },
    salt
  );
  const snapASerialized = JSON.stringify(snapA);
  assert.strictEqual(snapASerialized.includes(secretEmail), false);
  assert.strictEqual(snapASerialized.includes(secretJwt), false);
  assert.strictEqual(snapASerialized.includes(secretKey), false);
  assert.strictEqual(snapASerialized.includes("11111111-2222-4333-8444-555555555555"), false);
  assert.strictEqual(snapA.fingerprints.length >= 3, true);

  // 3. Verdict classifier: Positive CRITICAL unauth & HIGH IDOR vs Negative anti-FP controls
  const anonLeak = eng.classifyEndpointDiff(snapA, snapA, "anonymous", false);
  assert.strictEqual(anonLeak.severity, "CRITICAL");
  assert.strictEqual(anonLeak.code, "UNAUTH_DATA_LEAK");

  const snapBOverlap = await eng.summarizeResponseForSnapshot(
    {
      url: "https://app.acme.test/api/invoices/inv_99123",
      status: 200,
      contentType: "application/json",
      bodyText: JSON.stringify({
        invoiceId: "11111111-2222-4333-8444-555555555555",
        viewer: "bob@acme-tenant-b.test",
      }),
    },
    salt
  );
  const idorOverlap = eng.classifyEndpointDiff(snapA, snapBOverlap, "identity_b", false);
  assert.strictEqual(idorOverlap.severity, "HIGH");
  assert.strictEqual(idorOverlap.code, "IDOR_RECORD_OVERLAP");

  const snapBScoped = await eng.summarizeResponseForSnapshot(
    {
      url: "https://app.acme.test/api/invoices/inv_99123",
      status: 200,
      contentType: "application/json",
      bodyText: JSON.stringify({
        invoiceId: "99999999-8888-4777-8666-555555555555",
        ownerEmail: "bob@acme-tenant-b.test",
      }),
    },
    salt
  );
  const passScoped = eng.classifyEndpointDiff(snapA, snapBScoped, "identity_b", false);
  assert.strictEqual(passScoped.severity, "PASS");
  assert.strictEqual(passScoped.code, "TENANT_SCOPED");

  const blocked403 = eng.classifyEndpointDiff(
    snapA,
    { url: snapA.url, status: 403, isLoginGate: false, fingerprints: [] },
    "identity_b",
    false
  );
  assert.strictEqual(blocked403.severity, "PASS");
  assert.strictEqual(blocked403.code, "ACCESS_BLOCKED");

  const spaShellSnap = await eng.summarizeResponseForSnapshot(
    {
      url: "https://app.acme.test/dashboard",
      status: 200,
      contentType: "text/html",
      bodyText: "<!doctype html><html><body><div id='__next'></div><script src='/app.js'></script></body></html>",
    },
    salt
  );
  assert.strictEqual(spaShellSnap.isSpaShell, true);
  const shellVerdict = eng.classifyEndpointDiff(spaShellSnap, spaShellSnap, "anonymous", false);
  assert.strictEqual(shellVerdict.severity, "INFO");
  assert.strictEqual(shellVerdict.code, "SPA_SHELL_ONLY");

  const publicSnap = await eng.summarizeResponseForSnapshot(
    {
      url: "https://app.acme.test/api/plans",
      status: 200,
      contentType: "application/json",
      bodyText: JSON.stringify({ tiers: ["starter", "pro"], currency: "USD" }),
    },
    salt
  );
  const publicAnon = eng.classifyEndpointDiff(publicSnap, publicSnap, "anonymous", false);
  assert.strictEqual(publicAnon.severity, "INFO");
  assert.strictEqual(publicAnon.code, "PUBLIC_ENDPOINT");
  const suppressedB = eng.classifyEndpointDiff(publicSnap, publicSnap, "identity_b", true);
  assert.strictEqual(suppressedB.severity, "INFO");

  // 4. HTML report escaping, CSP & audit/sanitize links check
  const xssFinding = eng.classifyEndpointDiff(snapA, snapA, "identity_b", false);
  xssFinding.url = 'https://app.acme.test/api/items?q=<script>alert(1)</script>&e=' + secretEmail;
  const html = eng.buildIdorHtmlReport(
    {
      origin: "https://app.acme.test",
      mode: "identity_b",
      generatedAt: "2026-12-06T10:00:00Z",
      findings: [xssFinding, passScoped],
      supabaseAdvisories: selected.supabaseAdvisories,
    },
    "zh"
  );
  assert.strictEqual(html.includes("<script>alert(1)</script>"), false);
  assert.strictEqual(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"), true);
  assert.strictEqual(html.includes(secretEmail), false);
  assert.strictEqual(html.includes('x-dns-prefetch-control'), true);
  assert.strictEqual(html.includes("default-src 'none'"), true);
  assert.strictEqual(html.includes("https://wasabihu.github.io/blog/audit/"), true);
  assert.strictEqual(html.includes("https://zeroink.tidyuse.com/sanitize/"), true);

  // 5. Query param secrets & extended token formats are redacted across snapshot + HTML report
  const queryLeakUrl =
    "https://u1:PASS99@app.acme.test/api/export?org_id=42&access_token=tok_secret_abc&api_key=ntn_1234567890abcdef&code=oauth_code_99&signature=sig_xyz";
  const fakeTokens = {
    gh: ["github_pat", "11ABCDEFGH0123456789_secret"].join("_"),
    ghu: ["ghu", "1234567890abcdef"].join("_"),
    oai: ["sk", "proj", "1234567890abcdef123456"].join("-"),
    ant: ["sk", "ant", "api03", "1234567890abcdef12"].join("-"),
    ntn: ["ntn", "1234567890abcdef"].join("_"),
    slack: ["xoxb", "1234567890", "1234567890", "abcdef"].join("-"),
  };
  const querySnap = await eng.summarizeResponseForSnapshot(
    {
      url: queryLeakUrl,
      status: 200,
      contentType: "application/json",
      bodyText: JSON.stringify(fakeTokens),
    },
    salt
  );
  assert.strictEqual(querySnap.url.includes("PASS99"), false);
  assert.strictEqual(querySnap.url.includes("tok_secret_abc"), false);
  assert.strictEqual(querySnap.url.includes(fakeTokens.ntn), false);
  assert.strictEqual(querySnap.url.includes("oauth_code_99"), false);
  assert.strictEqual(querySnap.url.includes("sig_xyz"), false);
  assert.strictEqual(querySnap.url.includes("org_id=42"), true);

  const scrubCheck = eng.scrubSensitiveText(Object.values(fakeTokens).join(" "));
  for (const rawTok of Object.values(fakeTokens)) {
    assert.strictEqual(scrubCheck.includes(rawTok), false, `expected ${rawTok} redacted`);
  }

  const queryFinding = eng.classifyEndpointDiff(querySnap, querySnap, "identity_b", false);
  const queryHtml = eng.buildIdorHtmlReport(
    {
      origin: "https://app.acme.test",
      mode: "identity_b",
      generatedAt: "2026-12-06T10:00:00Z",
      findings: [queryFinding],
      supabaseAdvisories: [],
    },
    "en"
  );
  assert.strictEqual(queryHtml.includes("tok_secret_abc"), false);
  assert.strictEqual(queryHtml.includes("oauth_code_99"), false);
  assert.strictEqual(queryHtml.includes("[REDACTED_PARAM]"), true);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        subprocess.run([node, "-e", harness, str(engine_js)], check=True)


if __name__ == "__main__":
    unittest.main()
