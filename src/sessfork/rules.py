"""Opt-in global routing rule renderer and idempotent multi-IDE installer for sessfork."""

from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from sessfork.chrome import BrowserProfileError, real_user_home
from sessfork.mcp_setup import detect_installed_targets, find_codex_binary

RULE_START_MARKER = "<!-- sessfork:start -->"
RULE_END_MARKER = "<!-- sessfork:end -->"
STANDALONE_RULE_FILENAME = "sessfork-routing.md"
VALID_RULE_TARGETS = (
    "auto",
    "antigravity",
    "claude",
    "cursor",
    "opencode",
    "gemini",
    "workbuddy",
    "windsurf",
    "codex",
    "all",
    "none",
)

_MAX_SCAN_BYTES = 256 * 1024
_CUSTOM_TOOL_RE = re.compile(r"\b(sessfork-moli|sessfork-browser|sessfork api)\b")
_CUSTOM_HEADING_RE = re.compile(r"(?im)^#{1,6}\s+.*sessfork")

CANONICAL_ROUTING_RULE = """## sessfork — Background Web & Auth Routing

- For authenticated or public web tasks, forms, file uploads, and recurring dashboard JSON, prefer `sessfork` over foreground browser control, scraping scripts, or asking the user to click/drag manually—including when a CLI or API lacks an endpoint or write permission (e.g. external PR attachments or web-only settings).
- Escalate cleanly: **L1** `sessfork api` for recurring read-only JSON endpoints -> **L2** `sessfork-moli` (run `sessfork <domain>` first; next `browser_navigate` auto-reloads) -> fallback `sessfork-browser` (after closing Moli via `browser_close`) -> **L3** `browser_handoff` for 2FA/SSO/CAPTCHA or explicit human submit review (never bypass bot checks).
- Save tokens: prefer `browser_navigate(extract=...)`, `browser_find`, `browser_inspect_forms`, and `browser_fill_form` over repeated full snapshots; call `browser_close` after heavy SPAs.
- Security: pass explicit domains only (never `--all-domains`); never read or echo `~/.sessfork/state.json`, `~/.sessfork/keys.json`, or raw cookies/tokens."""


@dataclass(frozen=True)
class RuleTargetSpec:
    target: str
    mode: str  # "standalone" | "fenced" | "manual"
    path: Optional[Path]
    hint: str = ""


def render_rule_block(include_markers: bool = True) -> str:
    """Return the concise global routing rule block (with or without HTML fence markers)."""
    body = CANONICAL_ROUTING_RULE.strip()
    if not include_markers:
        return body + "\n"
    return f"{RULE_START_MARKER}\n{body}\n{RULE_END_MARKER}\n"


def _expand_targets(target: str, home: Optional[Path] = None) -> List[str]:
    if target not in VALID_RULE_TARGETS:
        raise ValueError(
            f"Unsupported rule target {target!r}; choose from: {', '.join(VALID_RULE_TARGETS)}"
        )
    if target == "none":
        return []
    if target == "auto":
        return detect_installed_targets(home=home)
    if target == "all":
        targets = [
            "antigravity",
            "claude",
            "cursor",
            "opencode",
            "gemini",
            "workbuddy",
            "windsurf",
        ]
        if find_codex_binary() is not None:
            targets.append("codex")
        return targets
    return [target]


def target_rule_specs(target: str = "auto", home: Optional[Path] = None) -> List[RuleTargetSpec]:
    """Resolve global routing rule destinations for the requested harness target(s)."""
    root = (home or real_user_home()).expanduser()
    specs: List[RuleTargetSpec] = []
    seen_resolved_paths: set[Path] = set()

    def _add_spec(name: str, mode: str, path: Optional[Path], hint: str = "") -> None:
        if path is not None:
            resolved_key = path.parent.resolve() / path.name
            if resolved_key in seen_resolved_paths:
                return
            seen_resolved_paths.add(resolved_key)
        specs.append(RuleTargetSpec(target=name, mode=mode, path=path, hint=hint))

    for sub in _expand_targets(target, home=home):
        if sub == "antigravity":
            root_rules_dir = root / ".gemini" / "config" / "rules"
            _add_spec("antigravity", "standalone", root_rules_dir / STANDALONE_RULE_FILENAME)
            if home is None and not os.environ.get("SESSFORK_HOME"):
                env_home = Path.home().expanduser()
                env_cfg = env_home / ".gemini" / "config"
                if env_home.resolve() != root.resolve() and env_cfg.is_dir():
                    env_rules_dir = env_cfg / "rules"
                    # Deduplicate symlinked profile rules dirs pointing at the same target dir.
                    if env_rules_dir.resolve() != root_rules_dir.resolve():
                        _add_spec(
                            "antigravity",
                            "standalone",
                            env_rules_dir / STANDALONE_RULE_FILENAME,
                        )
        elif sub == "claude":
            _add_spec("claude", "fenced", root / ".claude" / "CLAUDE.md")
        elif sub == "codex":
            codex_env = os.environ.get("CODEX_HOME", "").strip()
            if home is None and codex_env and not os.environ.get("SESSFORK_HOME"):
                codex_dir = Path(codex_env).expanduser()
            else:
                codex_dir = root / ".codex"
            _add_spec("codex", "fenced", codex_dir / "AGENTS.md")
        elif sub == "gemini":
            _add_spec("gemini", "fenced", root / ".gemini" / "GEMINI.md")
        elif sub == "opencode":
            _add_spec("opencode", "fenced", root / ".config" / "opencode" / "AGENTS.md")
        elif sub == "windsurf":
            _add_spec(
                "windsurf",
                "fenced",
                root / ".codeium" / "windsurf" / "memories" / "global_rules.md",
            )
        elif sub == "cursor":
            _add_spec(
                "cursor",
                "manual",
                None,
                hint=(
                    "Run `sessfork rules print` and paste into Cursor Settings -> Rules for AI "
                    "(or a project `.cursor/rules/sessfork.mdc`)."
                ),
            )
        elif sub == "workbuddy":
            _add_spec(
                "workbuddy",
                "manual",
                None,
                hint="Run `sessfork rules print` and paste into WorkBuddy global instructions.",
            )
    return specs


def _ensure_no_symlink(path: Path) -> None:
    if path.is_symlink() or path.parent.is_symlink():
        raise BrowserProfileError(f"Refusing to touch symlinked rule path: {path}")


def _read_rule_text_strict(path: Path) -> str:
    try:
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BrowserProfileError(
            f"Rule file {path} is not valid UTF-8; refusing to modify."
        ) from exc


def _write_text_atomic_no_symlink(dest: Path, content: str, mode: int = 0o644) -> None:
    _ensure_no_symlink(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.parent.is_symlink():
        raise BrowserProfileError(f"Refusing to write rule file into symlinked directory: {dest.parent}")
    if dest.is_file():
        mode = dest.stat().st_mode & 0o777
    fd, tmp_name = tempfile.mkstemp(prefix=".sessfork_rule_", suffix=".tmp", dir=str(dest.parent))
    fd_owned = True
    try:
        os.fchmod(fd, mode)
        fd_owned = False
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
        os.replace(tmp_name, dest)
    except BaseException:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise


def _find_custom_sibling_rule(dest: Path) -> Optional[Path]:
    rules_dir = dest.parent
    if not rules_dir.is_dir():
        return None
    try:
        entries = sorted(rules_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return None
    for entry in entries:
        if entry.name == dest.name or entry.suffix.lower() != ".md":
            continue
        if entry.is_symlink() or not entry.is_file():
            continue
        if "sessfork" in entry.stem.lower():
            return entry
        try:
            if entry.stat().st_size > _MAX_SCAN_BYTES:
                continue
            text = entry.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if _CUSTOM_TOOL_RE.search(text):
            return entry
    return None


def _has_custom_inline_rule(text: str) -> bool:
    return bool(_CUSTOM_TOOL_RE.search(text) or _CUSTOM_HEADING_RE.search(text))


def _locate_marker_span(text: str, path: Path) -> Optional[Tuple[int, int]]:
    if RULE_START_MARKER not in text and RULE_END_MARKER not in text:
        return None
    # Only standalone marker lines outside Markdown code fences are ours.
    start_count = end_count = offset = 0
    start_idx = end_idx = end_pos = -1
    fence = ""
    for line in text.splitlines(keepends=True):
        content = line.rstrip(" \t\r\n")
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})", content)
        if fence:
            if marker and marker.group(1).startswith(fence) and marker.end() == len(content):
                fence = ""
        elif marker:
            # A backtick in the info string makes this inline code, not an opener.
            if marker.group(1).startswith("~") or "`" not in content[marker.end():]:
                fence = marker.group(1)
        elif content == RULE_START_MARKER:
            start_count += 1
            start_idx = offset
        elif content == RULE_END_MARKER:
            end_count += 1
            end_idx = offset
            end_pos = offset + len(line)
        offset += len(line)
    if start_count == 0 and end_count == 0:
        return None
    if start_count != 1 or end_count != 1:
        raise BrowserProfileError(
            f"Malformed sessfork rule markers in {path} "
            f"(found {start_count} start and {end_count} end markers); refusing to modify."
        )
    if end_idx < start_idx:
        raise BrowserProfileError(
            f"Malformed sessfork rule markers in {path} (end precedes start); refusing to modify."
        )
    return start_idx, end_pos


def _remove_span_cleanly(text: str, start: int, end: int) -> str:
    before = text[:start].rstrip()
    after = text[end:].lstrip()
    if before and after:
        return f"{before}\n\n{after.rstrip()}\n"
    if before:
        return f"{before}\n"
    if after:
        return f"{after.rstrip()}\n"
    return ""


def _record(
    spec: RuleTargetSpec,
    status: str,
    detail: str = "",
    custom_rule_path: Optional[Path] = None,
) -> Dict[str, Any]:
    item: Dict[str, Any] = {
        "target": spec.target,
        "mode": spec.mode,
        "path": str(spec.path) if spec.path is not None else None,
        "status": status,
        "detail": detail,
    }
    if custom_rule_path is not None:
        item["custom_rule_path"] = str(custom_rule_path)
    return item


def install_global_rules(
    target: str = "auto",
    home: Optional[Path] = None,
    force: bool = False,
) -> List[Dict[str, Any]]:
    """Opt-in install or idempotently update concise global routing rules."""
    block = render_rule_block(include_markers=True)
    results: List[Dict[str, Any]] = []

    for spec in target_rule_specs(target, home=home):
        if spec.mode == "manual" or spec.path is None:
            results.append(_record(spec, "manual_only", detail=spec.hint))
            continue

        dest = spec.path
        _ensure_no_symlink(dest)

        if spec.mode == "standalone" and not dest.is_file():
            if not force:
                sibling = _find_custom_sibling_rule(dest)
                if sibling is not None:
                    results.append(
                        _record(
                            spec,
                            "skipped_custom_rule",
                            detail=(
                                f"Detected existing custom rule at {sibling}; "
                                "skipping to avoid duplicate routing rules (pass --force to override)."
                            ),
                            custom_rule_path=sibling,
                        )
                    )
                    continue
            _write_text_atomic_no_symlink(dest, block)
            results.append(_record(spec, "installed", detail="Created managed standalone rule file."))
            continue

        # Even a standalone filename may belong to the user. Only replace a
        # marked block, keeping surrounding bytes (including CRLF) intact.
        if dest.is_file():
            existing = _read_rule_text_strict(dest)
            span = _locate_marker_span(existing, dest)
            if span is not None:
                start, end = span
                updated = f"{existing[:start]}{block}{existing[end:]}"
                if updated == existing:
                    results.append(_record(spec, "unchanged", detail="Managed block already up to date."))
                else:
                    _write_text_atomic_no_symlink(dest, updated)
                    results.append(_record(spec, "updated", detail="Updated managed rule block."))
                continue
            if not force and (spec.mode == "standalone" or _has_custom_inline_rule(existing)):
                results.append(
                    _record(
                        spec,
                        "skipped_custom_rule",
                        detail=(
                            f"Detected existing custom sessfork rule in {dest}; "
                            "skipping to avoid duplicate routing rules (pass --force to override)."
                        ),
                        custom_rule_path=dest,
                    )
                )
                continue
            if spec.mode == "standalone":
                separator = "" if not existing or existing.endswith("\n") else "\n"
                new_content = existing + separator + block
            else:
                prefix = existing.rstrip()
                new_content = f"{prefix}\n\n{block}" if prefix else block
            if _locate_marker_span(new_content, dest) is None:
                raise BrowserProfileError(f"Unclosed Markdown code fence in {dest}; refusing to append rules.")
            _write_text_atomic_no_symlink(dest, new_content)
            results.append(_record(spec, "installed", detail="Appended managed rule block."))
        else:
            _write_text_atomic_no_symlink(dest, block)
            results.append(_record(spec, "installed", detail="Created file with managed rule block."))

    return results


def remove_global_rules(
    target: str = "auto",
    home: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """Remove only sessfork-managed rule files or marker-fenced blocks, preserving user content."""
    results: List[Dict[str, Any]] = []

    for spec in target_rule_specs(target, home=home):
        if spec.mode == "manual" or spec.path is None:
            results.append(_record(spec, "manual_only", detail=spec.hint))
            continue

        dest = spec.path
        _ensure_no_symlink(dest)
        if not dest.is_file():
            results.append(_record(spec, "not_installed", detail="No managed rule present."))
            continue

        existing = _read_rule_text_strict(dest)
        span = _locate_marker_span(existing, dest)
        if span is None:
            results.append(_record(spec, "not_installed", detail="No managed rule markers present."))
            continue
        if spec.mode == "standalone":
            remaining = existing[:span[0]] + existing[span[1]:]
        else:
            remaining = _remove_span_cleanly(existing, span[0], span[1])
        if remaining:
            _write_text_atomic_no_symlink(dest, remaining)
            results.append(
                _record(spec, "removed", detail="Removed managed rule block; preserved surrounding content.")
            )
        else:
            dest.unlink()
            results.append(_record(spec, "removed", detail="Removed rule block and deleted now-empty file."))

    return results


def inspect_global_rules(
    target: str = "auto",
    home: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """Read-only status check for managed and custom sessfork routing rules across harnesses."""
    results: List[Dict[str, Any]] = []

    for spec in target_rule_specs(target, home=home):
        if spec.mode == "manual" or spec.path is None:
            results.append(_record(spec, "manual_only", detail=spec.hint))
            continue

        dest = spec.path
        if dest.is_symlink() or dest.parent.is_symlink():
            results.append(_record(spec, "symlink_blocked", detail=f"Symlink detected at {dest}."))
            continue

        if spec.mode == "standalone" and not dest.is_file():
            sibling = _find_custom_sibling_rule(dest)
            if sibling is not None:
                results.append(
                    _record(
                        spec,
                        "custom_rule_detected",
                        detail=f"Custom rule detected at {sibling}.",
                        custom_rule_path=sibling,
                    )
                )
                continue
            results.append(_record(spec, "not_installed", detail="No managed rule installed."))
            continue

        if not dest.is_file():
            results.append(_record(spec, "not_installed", detail="Rule file does not exist."))
            continue

        existing = dest.read_text(encoding="utf-8", errors="ignore")
        try:
            span = _locate_marker_span(existing, dest)
        except BrowserProfileError as exc:
            results.append(_record(spec, "malformed_markers", detail=str(exc)))
            continue
        if span is not None:
            results.append(_record(spec, "installed", detail="Managed rule block present."))
        elif spec.mode == "standalone" or _has_custom_inline_rule(existing):
            results.append(
                _record(
                    spec,
                    "custom_rule_detected",
                    detail=f"Custom sessfork rule text detected in {dest}.",
                    custom_rule_path=dest,
                )
            )
        else:
            results.append(_record(spec, "not_installed", detail="No managed rule markers present."))

    return results
