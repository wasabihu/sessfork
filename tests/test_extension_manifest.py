"""Regression tests for least-privilege MV3 extension manifest, helpers, and store packages."""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import sys
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXT_DIR = ROOT / "extension"
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import package_cws_store  # noqa: E402
import package_edge_store  # noqa: E402


class ExtensionManifestAndPackagingTests(unittest.TestCase):
    def test_manifest_uses_optional_host_permissions_only(self) -> None:
        manifest = json.loads((EXT_DIR / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest.get("manifest_version"), 3)
        self.assertNotIn("host_permissions", manifest)
        self.assertEqual(
            manifest.get("optional_host_permissions"),
            ["http://*/*", "https://*/*"],
        )
        perms = manifest.get("permissions", [])
        self.assertIn("activeTab", perms)
        self.assertIn("cookies", perms)
        self.assertIn("scripting", perms)
        self.assertIn("storage", perms)
        self.assertIn("nativeMessaging", perms)
        self.assertNotIn("tabs", perms)
        self.assertNotIn("background", manifest)
        self.assertLessEqual(len(manifest.get("name", "")), 45)
        self.assertLessEqual(len(manifest.get("description", "")), 132)

    def test_popup_js_syntax_and_origin_helpers(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")

        popup_js = EXT_DIR / "popup.js"
        subprocess.run([node, "--check", str(popup_js)], check=True)

        harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const src = fs.readFileSync(process.argv[1], "utf8");
const fakeDoc = { addEventListener: () => {} };
const ctx = {
  URL,
  Set,
  Map,
  console,
  navigator: { language: "en-US" },
  window: { localStorage: { getItem: () => null, setItem: () => {} } },
  document: fakeDoc,
  chrome: {},
};
vm.runInNewContext(src, ctx);

assert.deepStrictEqual(
  Array.from(ctx.buildOriginPatterns("https://app.github.com/settings?x=1", "app.github.com", false)),
  ["https://app.github.com/*"]
);
assert.deepStrictEqual(
  Array.from(ctx.buildOriginPatterns("http://localhost:3000/api", "localhost", false)),
  ["http://localhost/*"]
);
assert.deepStrictEqual(
  Array.from(ctx.buildOriginPatterns("http://localhost:3000/api", "localhost", true)),
  ["http://localhost/*"]
);
assert.deepStrictEqual(
  Array.from(ctx.buildOriginPatterns("https://app.github.com/settings", "github.com", true)),
  ["https://*.github.com/*", "http://*.github.com/*"]
);
assert.deepStrictEqual(
  Array.from(ctx.buildOriginPatterns("https://demo.vercel.app/", "vercel.app", true)),
  ["https://demo.vercel.app/*"]
);
assert.deepStrictEqual(
  Array.from(ctx.buildOriginPatterns("chrome://extensions", "extensions", false)),
  []
);
assert.strictEqual(ctx.computeRegistrableDomain("sub.demo.co.uk"), "demo.co.uk");
assert.strictEqual(ctx.hostMatchesDomain("app.github.com", "github.com"), true);
assert.strictEqual(ctx.hostMatchesDomain("badgithub.com", "github.com"), false);

// Cookie TTL clamping: never lengthens short cookies, clamps long & session cookies.
const sessCookie = { name: "sid", value: "x", domain: "a.com", httpOnly: true, secure: true };
assert.strictEqual(ctx.mapChromeCookie(sessCookie, 2000).expires, 2000);
assert.strictEqual(ctx.mapChromeCookie(sessCookie, 0).expires, undefined);
const longCookie = { ...sessCookie, expirationDate: 9000 };
assert.strictEqual(ctx.mapChromeCookie(longCookie, 2000).expires, 2000);
const shortCookie = { ...sessCookie, expirationDate: 500 };
assert.strictEqual(ctx.mapChromeCookie(shortCookie, 2000).expires, 500);
"""
        subprocess.run([node, "-e", harness, str(popup_js)], check=True)

    def test_store_zips_strip_key_and_enforce_least_privilege(self) -> None:
        cws_zip, cws_ver = package_cws_store.build_cws_zip()
        edge_zip, edge_ver = package_edge_store.build_edge_zip()
        self.assertEqual(cws_ver, edge_ver)

        for zp in (cws_zip, edge_zip):
            self.assertTrue(zp.is_file(), f"Missing ZIP: {zp}")
            with zipfile.ZipFile(zp, "r") as zf:
                names = zf.namelist()
                self.assertEqual(names, sorted(names))
                self.assertIn("manifest.json", names)
                self.assertIn("idor_engine.js", names)
                self.assertIn("popup.html", names)
                self.assertIn("popup.js", names)
                manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
                self.assertNotIn("key", manifest)
                self.assertNotIn("host_permissions", manifest)
                self.assertEqual(
                    manifest.get("optional_host_permissions"),
                    ["http://*/*", "https://*/*"],
                )
                self.assertIn("storage", manifest.get("permissions", []))
                self.assertNotIn("tabs", manifest.get("permissions", []))
                self.assertNotIn("background", manifest)


if __name__ == "__main__":
    unittest.main()
