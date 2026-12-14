#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$REPO_ROOT/.site-dist"
DRY_RUN=false

if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=true
elif [[ -n "${1:-}" ]]; then
  echo "Usage: $0 [--dry-run]" >&2
  exit 2
fi

cleanup() {
  rm -rf "$DIST_DIR"
}
trap cleanup EXIT

rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

# Whitelist-only staging: publish landing page + privacy + SEO manifests + assets only (no internal markdown docs)
cp "$REPO_ROOT/docs/index.html" "$DIST_DIR/index.html"
cp "$REPO_ROOT/docs/privacy.html" "$DIST_DIR/privacy.html"
cp "$REPO_ROOT/docs/robots.txt" "$DIST_DIR/robots.txt"
cp "$REPO_ROOT/docs/sitemap.xml" "$DIST_DIR/sitemap.xml"
cp "$REPO_ROOT/docs/llms.txt" "$DIST_DIR/llms.txt"
cp "$REPO_ROOT/docs/404.html" "$DIST_DIR/404.html"
cp "$REPO_ROOT/docs/76f86c8f8fe24344a270fc99649d5f3b.txt" "$DIST_DIR/76f86c8f8fe24344a270fc99649d5f3b.txt"
rsync -a --exclude='.DS_Store' "$REPO_ROOT/docs/assets/" "$DIST_DIR/assets/"

echo "Staged public assets in $DIST_DIR:"
(cd "$DIST_DIR" && find . -type f | sort | sed 's|^\./|  - |')

if [[ "$DRY_RUN" == "true" ]]; then
  echo "Dry-run complete (skipped wrangler deploy)."
  exit 0
fi

cd "$REPO_ROOT"
if [[ -n "${WRANGLER_BIN:-}" ]]; then
  "$WRANGLER_BIN" deploy
elif command -v wrangler >/dev/null 2>&1; then
  wrangler deploy
else
  npx wrangler deploy
fi
