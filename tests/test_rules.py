"""Unit tests for L1 SKILL.md alignment and L2 opt-in global routing rules."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from sessfork.chrome import BrowserProfileError
from sessfork.cli import main
from sessfork.mcp_setup import _FALLBACK_SKILL_MD, install_agent_skills
from sessfork.rules import (
    RULE_END_MARKER,
    RULE_START_MARKER,
    STANDALONE_RULE_FILENAME,
    inspect_global_rules,
    install_global_rules,
    remove_global_rules,
    render_rule_block,
    target_rule_specs,
)


class TestSkillAndRules(unittest.TestCase):
    def test_skill_files_identical_and_trigger_coverage(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        canonical = (repo_root / "skills" / "sessfork" / "SKILL.md").read_bytes()
        packaged = (repo_root / "src" / "sessfork" / "data" / "SKILL.md").read_bytes()
        self.assertEqual(canonical, packaged)

        canonical_text = canonical.decode("utf-8")
        frontmatter = canonical_text.split("---", 2)[1]
        for expected in (
            "sessfork api",
            "sessfork-moli",
            "sessfork-browser",
            "browser_handoff",
            "CLI/API lacks an endpoint or write permission",
        ):
            self.assertIn(expected, frontmatter)
            self.assertIn(expected, _FALLBACK_SKILL_MD)

    def test_install_agent_skills_conditional_paths_and_symlink_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bare = Path(tmp) / "bare"
            bare.mkdir()
            written_bare = install_agent_skills(home=bare)
            self.assertEqual(len(written_bare), 2)

            rich = Path(tmp) / "rich"
            (rich / ".claude").mkdir(parents=True)
            (rich / ".codex").mkdir(parents=True)
            (rich / ".cursor").mkdir(parents=True)
            written_rich = install_agent_skills(home=rich)
            self.assertEqual(len(written_rich), 5)
            self.assertTrue((rich / ".codex" / "skills" / "sessfork" / "SKILL.md").is_file())
            self.assertTrue((rich / ".cursor" / "skills" / "sessfork" / "SKILL.md").is_file())

            # Re-run is idempotent
            self.assertEqual(install_agent_skills(home=rich), [])

            # Symlink target fails closed
            sym_home = Path(tmp) / "sym"
            target_dir = sym_home / ".gemini" / "skills" / "sessfork"
            target_dir.mkdir(parents=True)
            decoy = Path(tmp) / "decoy.md"
            decoy.write_text("keep", encoding="utf-8")
            (target_dir / "SKILL.md").symlink_to(decoy)
            with self.assertRaises(BrowserProfileError):
                install_agent_skills(home=sym_home)
            self.assertEqual(decoy.read_text(encoding="utf-8"), "keep")

    def test_install_idempotent_update_and_remove_all_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            # Pre-populate user content in fenced files
            claude_md = home / ".claude" / "CLAUDE.md"
            claude_md.parent.mkdir(parents=True)
            claude_md.write_text("# My Claude Rules\n\nAlways reply concisely.\n", encoding="utf-8")

            codex_md = home / ".codex" / "AGENTS.md"
            codex_md.parent.mkdir(parents=True)
            codex_md.write_text(
                f"# Header\n\n{RULE_START_MARKER}\nold rule\n{RULE_END_MARKER}\n\n# Footer\n",
                encoding="utf-8",
            )

            # First install
            res_ag = install_global_rules(target="antigravity", home=home)
            self.assertEqual(res_ag[0]["status"], "installed")
            ag_file = home / ".gemini" / "config" / "rules" / STANDALONE_RULE_FILENAME
            self.assertTrue(ag_file.is_file())

            # Idempotent re-install
            self.assertEqual(install_global_rules(target="antigravity", home=home)[0]["status"], "unchanged")

            # Fenced append preserves existing text
            res_claude = install_global_rules(target="claude", home=home)
            self.assertEqual(res_claude[0]["status"], "installed")
            claude_text = claude_md.read_text(encoding="utf-8")
            self.assertIn("# My Claude Rules", claude_text)
            self.assertIn(RULE_START_MARKER, claude_text)
            self.assertIn(RULE_END_MARKER, claude_text)
            self.assertEqual(install_global_rules(target="claude", home=home)[0]["status"], "unchanged")

            # Fenced in-place update preserves header and footer
            res_codex = install_global_rules(target="codex", home=home)
            self.assertEqual(res_codex[0]["status"], "updated")
            codex_text = codex_md.read_text(encoding="utf-8")
            self.assertIn("# Header", codex_text)
            self.assertIn("# Footer", codex_text)
            self.assertNotIn("old rule", codex_text)
            self.assertIn("sessfork api", codex_text)

            # Remaining fenced targets + manual targets
            for tgt in ("gemini", "opencode", "windsurf"):
                r = install_global_rules(target=tgt, home=home)
                self.assertEqual(r[0]["status"], "installed")
            for tgt in ("cursor", "workbuddy"):
                r = install_global_rules(target=tgt, home=home)
                self.assertEqual(r[0]["status"], "manual_only")
                self.assertIsNone(r[0]["path"])

            # Remove preserves surrounding text for claude/codex and unlinks empty gemini/opencode/windsurf
            self.assertEqual(remove_global_rules(target="antigravity", home=home)[0]["status"], "removed")
            self.assertFalse(ag_file.exists())

            self.assertEqual(remove_global_rules(target="claude", home=home)[0]["status"], "removed")
            self.assertEqual(
                claude_md.read_text(encoding="utf-8"),
                "# My Claude Rules\n\nAlways reply concisely.\n",
            )

            self.assertEqual(remove_global_rules(target="codex", home=home)[0]["status"], "removed")
            self.assertEqual(codex_md.read_text(encoding="utf-8"), "# Header\n\n# Footer\n")

            self.assertEqual(remove_global_rules(target="gemini", home=home)[0]["status"], "removed")
            self.assertFalse((home / ".gemini" / "GEMINI.md").exists())
            self.assertEqual(remove_global_rules(target="gemini", home=home)[0]["status"], "not_installed")

    def test_antigravity_preserves_same_name_and_surrounding_user_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            dest = home / ".gemini" / "config" / "rules" / STANDALONE_RULE_FILENAME
            dest.parent.mkdir(parents=True)
            prefix = b"# Personal rules\r\n  Keep this indentation.\r\n"
            suffix = b"  Keep this too.\r\n"
            dest.write_bytes(prefix)
            dest.chmod(0o600)
            self.assertEqual(inspect_global_rules("antigravity", home)[0]["status"], "custom_rule_detected")
            self.assertEqual(install_global_rules("antigravity", home)[0]["status"], "skipped_custom_rule")
            self.assertEqual(remove_global_rules("antigravity", home)[0]["status"], "not_installed")
            self.assertEqual(dest.read_bytes(), prefix)

            install_global_rules("antigravity", home, force=True)
            self.assertTrue(dest.read_bytes().startswith(prefix))
            if os.name == "posix":
                self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
            self.assertIn(RULE_START_MARKER.encode(), dest.read_bytes())
            older = f"{RULE_START_MARKER}\nold rule\n{RULE_END_MARKER}\n".encode()
            dest.write_bytes(prefix + older + suffix)
            self.assertEqual(install_global_rules("antigravity", home)[0]["status"], "updated")
            self.assertEqual(install_global_rules("antigravity", home)[0]["status"], "unchanged")
            self.assertEqual(dest.read_bytes(), prefix + render_rule_block().encode() + suffix)
            remove_global_rules("antigravity", home)
            self.assertEqual(dest.read_bytes(), prefix + suffix)
            if os.name == "posix":
                self.assertEqual(dest.stat().st_mode & 0o777, 0o600)

            malformed = prefix + RULE_START_MARKER.encode()
            dest.write_bytes(malformed)
            self.assertEqual(inspect_global_rules("antigravity", home)[0]["status"], "malformed_markers")
            for action in (install_global_rules, remove_global_rules):
                with self.assertRaises(BrowserProfileError):
                    action("antigravity", home)
                self.assertEqual(dest.read_bytes(), malformed)

    def test_documented_marker_examples_are_not_managed_rules(self) -> None:
        for sample in (
            f"Start with `{RULE_START_MARKER}`.\nUser instructions\nEnd with `{RULE_END_MARKER}`.\n",
            f"```markdown\n{RULE_START_MARKER}\nUser instructions\n{RULE_END_MARKER}\n```\n",
            f"```inline```\n\n```\n{RULE_START_MARKER}\nUser instructions\n{RULE_END_MARKER}\n```\n",
            f"~~~\n{RULE_START_MARKER}\nUser instructions\n{RULE_END_MARKER}\n~~~\n",
        ):
            with self.subTest(sample=sample), tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp)
                dest = home / ".gemini" / "config" / "rules" / STANDALONE_RULE_FILENAME
                dest.parent.mkdir(parents=True)
                original = sample.replace("\n", "\r\n").encode()
                dest.write_bytes(original)
                self.assertEqual(inspect_global_rules("antigravity", home)[0]["status"], "custom_rule_detected")
                self.assertEqual(install_global_rules("antigravity", home)[0]["status"], "skipped_custom_rule")
                self.assertEqual(remove_global_rules("antigravity", home)[0]["status"], "not_installed")
                self.assertEqual(dest.read_bytes(), original)
                install_global_rules("antigravity", home, force=True)
                self.assertEqual(install_global_rules("antigravity", home)[0]["status"], "unchanged")
                remove_global_rules("antigravity", home)
                self.assertEqual(dest.read_bytes(), original)

    def test_unclosed_code_fence_does_not_swallow_managed_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            dest = home / ".gemini" / "config" / "rules" / STANDALONE_RULE_FILENAME
            dest.parent.mkdir(parents=True)
            original = b"# Notes\n```md\nunfinished\n"
            dest.write_bytes(original)
            with self.assertRaises(BrowserProfileError):
                install_global_rules("antigravity", home, force=True)
            self.assertEqual(dest.read_bytes(), original)

    def test_custom_rule_conflict_detection_and_force_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            rules_dir = home / ".gemini" / "config" / "rules"
            rules_dir.mkdir(parents=True)
            custom_file = rules_dir / "00-sessfork-first.md"
            custom_file.write_text("# Custom routing\nUse sessfork-moli first.\n", encoding="utf-8")

            status = inspect_global_rules(target="antigravity", home=home)
            self.assertEqual(status[0]["status"], "custom_rule_detected")
            self.assertEqual(status[0]["custom_rule_path"], str(custom_file))

            skipped = install_global_rules(target="antigravity", home=home)
            self.assertEqual(skipped[0]["status"], "skipped_custom_rule")
            self.assertFalse((rules_dir / STANDALONE_RULE_FILENAME).exists())

            forced = install_global_rules(target="antigravity", home=home, force=True)
            self.assertEqual(forced[0]["status"], "installed")
            self.assertTrue((rules_dir / STANDALONE_RULE_FILENAME).is_file())
            self.assertTrue(custom_file.is_file())

            # Removing managed rule never touches user custom sibling
            remove_global_rules(target="antigravity", home=home)
            self.assertFalse((rules_dir / STANDALONE_RULE_FILENAME).exists())
            self.assertTrue(custom_file.is_file())

            # Inline custom rule in CLAUDE.md
            claude_md = home / ".claude" / "CLAUDE.md"
            claude_md.parent.mkdir(parents=True)
            claude_md.write_text("Prefer sessfork-moli for logged-in web pages.\n", encoding="utf-8")
            self.assertEqual(
                inspect_global_rules(target="claude", home=home)[0]["status"],
                "custom_rule_detected",
            )
            self.assertEqual(
                install_global_rules(target="claude", home=home)[0]["status"],
                "skipped_custom_rule",
            )
            self.assertEqual(
                install_global_rules(target="claude", home=home, force=True)[0]["status"],
                "installed",
            )

    def test_symlink_and_malformed_markers_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            # Symlink parent directory
            real_rules = Path(tmp) / "real_rules"
            real_rules.mkdir()
            (home / ".gemini" / "config").mkdir(parents=True)
            (home / ".gemini" / "config" / "rules").symlink_to(real_rules)
            with self.assertRaises(BrowserProfileError):
                install_global_rules(target="antigravity", home=home)
            self.assertEqual(inspect_global_rules(target="antigravity", home=home)[0]["status"], "symlink_blocked")

            # Symlink target file
            claude_dir = home / ".claude"
            claude_dir.mkdir()
            decoy = Path(tmp) / "decoy_claude.md"
            decoy.write_text("untouched", encoding="utf-8")
            (claude_dir / "CLAUDE.md").symlink_to(decoy)
            with self.assertRaises(BrowserProfileError):
                install_global_rules(target="claude", home=home)
            self.assertEqual(decoy.read_text(encoding="utf-8"), "untouched")

            # Malformed markers
            gemini_md = home / ".gemini" / "GEMINI.md"
            gemini_md.write_text(f"prefix\n{RULE_START_MARKER}\nmissing end\n", encoding="utf-8")
            with self.assertRaises(BrowserProfileError):
                install_global_rules(target="gemini", home=home)
            with self.assertRaises(BrowserProfileError):
                remove_global_rules(target="gemini", home=home)
            self.assertEqual(
                inspect_global_rules(target="gemini", home=home)[0]["status"],
                "malformed_markers",
            )

            # Invalid UTF-8 bytes in existing rule file fail closed with BrowserProfileError.
            bad_utf8 = b"# notes \xff\xfe\n"
            opencode_md = home / ".config" / "opencode" / "AGENTS.md"
            opencode_md.parent.mkdir(parents=True, exist_ok=True)
            opencode_md.write_bytes(bad_utf8)
            with self.assertRaises(BrowserProfileError):
                install_global_rules(target="opencode", home=home, force=True)
            with self.assertRaises(BrowserProfileError):
                remove_global_rules(target="opencode", home=home)
            self.assertEqual(opencode_md.read_bytes(), bad_utf8)

    def test_deduplicates_symlinked_profile_antigravity_rules_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_home = Path(tmp) / "real_home"
            profile_home = Path(tmp) / "profile_home"
            real_rules = real_home / ".gemini" / "config" / "rules"
            real_rules.mkdir(parents=True)
            (profile_home / ".gemini" / "config").mkdir(parents=True)
            (profile_home / ".gemini" / "config" / "rules").symlink_to(real_rules)

            with (
                patch("sessfork.rules.real_user_home", return_value=real_home),
                patch.dict(os.environ, {"HOME": str(profile_home)}, clear=False),
            ):
                os.environ.pop("SESSFORK_HOME", None)
                specs = target_rule_specs("antigravity", home=None)
                self.assertEqual(len(specs), 1)
                self.assertEqual(specs[0].path, real_rules / STANDALONE_RULE_FILENAME)

    def test_cli_rules_and_setup_opt_in_contract(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            state_file = home / ".sessfork" / "state.json"
            with patch.dict(os.environ, {"SESSFORK_HOME": str(home), "HOME": str(home)}, clear=False):
                # rules print writes zero files
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(["rules", "print"])
                self.assertEqual(rc, 0)
                self.assertEqual(buf.getvalue(), render_rule_block(include_markers=False))
                self.assertFalse((home / ".gemini" / "config" / "rules").exists())

                # Plain --setup must NOT write any global rule file
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(["--setup", "--target", "antigravity", "--state-file", str(state_file), "--json"])
                self.assertEqual(rc, 0)
                setup_payload = json.loads(buf.getvalue())
                self.assertNotIn("rules", setup_payload)
                self.assertFalse((home / ".gemini" / "config" / "rules" / STANDALONE_RULE_FILENAME).exists())

                # --setup --install-rule opts in
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(
                        [
                            "--setup",
                            "--install-rule",
                            "--target",
                            "antigravity",
                            "--state-file",
                            str(state_file),
                            "--json",
                        ]
                    )
                self.assertEqual(rc, 0)
                payload = json.loads(buf.getvalue())
                self.assertEqual(payload["rules"][0]["status"], "installed")
                self.assertTrue((home / ".gemini" / "config" / "rules" / STANDALONE_RULE_FILENAME).is_file())

                # rules status / remove
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(["rules", "status", "--target", "antigravity", "--json"])
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(buf.getvalue())["results"][0]["status"], "installed")

                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(["--remove-rule", "--target", "antigravity", "--json"])
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(buf.getvalue())["results"][0]["status"], "removed")
                self.assertFalse((home / ".gemini" / "config" / "rules" / STANDALONE_RULE_FILENAME).exists())


if __name__ == "__main__":
    unittest.main()
