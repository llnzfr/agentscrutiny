import tempfile
import unittest
from pathlib import Path

from agentscrutiny.discovery import (
    FileEntry,
    is_env_file,
    is_ignored,
    is_instruction_file,
    is_mcp_config_file,
    is_settings_file,
    is_test_or_fixture_path,
    is_workflow_file,
    normalize_path,
    should_secret_scan,
    walk_repo,
)


def write(root: Path, rel: str, text: str = "x") -> Path:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


class DiscoveryTests(unittest.TestCase):
    def test_normalize_path_keeps_dotfiles(self):
        self.assertEqual(normalize_path("./.github/workflows/ci.yml"), ".github/workflows/ci.yml")
        self.assertEqual(normalize_path(".claude/settings.json"), ".claude/settings.json")
        self.assertEqual(normalize_path("a\\b\\c"), "a/b/c")

    def test_ignore_matches_path_and_basename(self):
        patterns = ["docs/**", "*.tmp", "vendor/*"]
        self.assertTrue(is_ignored("docs/a/b.md", patterns))
        self.assertTrue(is_ignored("x.tmp", patterns))
        self.assertTrue(is_ignored("vendor/lib/x.js", patterns))
        self.assertFalse(is_ignored("src/app.py", patterns))

    def test_instruction_path_detection(self):
        true_paths = [
            "AGENTS.md",
            "sub/CLAUDE.md",
            ".cursorrules",
            ".windsurfrules",
            ".clinerules",
            ".github/copilot-instructions.md",
            ".cursor/rules/security.mdc",
            ".claude/commands/review.md",
            ".claude/agents/tester.md",
            ".github/instructions/python.instructions.md",
            "docs/AGENTS.md",
        ]
        false_paths = ["README.md", "src/agents.md/foo.txt", "AGENTS.txt"]
        for path in true_paths:
            with self.subTest(path=path):
                self.assertTrue(is_instruction_file(path))
        for path in false_paths:
            with self.subTest(path=path):
                self.assertFalse(is_instruction_file(path))

    def test_mcp_settings_workflow_detection(self):
        self.assertTrue(is_mcp_config_file(".mcp.json"))
        self.assertTrue(is_mcp_config_file("config/claude_desktop_config.json"))
        self.assertTrue(is_mcp_config_file(".cursor/mcp.json"))
        self.assertTrue(is_mcp_config_file(".vscode/mcp.json"))
        self.assertTrue(is_mcp_config_file("mcp-servers.json"))
        self.assertFalse(is_mcp_config_file("package.json"))
        self.assertTrue(is_settings_file(".claude/settings.json"))
        self.assertTrue(is_settings_file(".claude/settings.local.json"))
        self.assertTrue(is_settings_file(".codex/config.toml"))
        self.assertFalse(is_settings_file(".claude/other.json"))
        self.assertTrue(is_workflow_file(".github/workflows/ci.yml"))
        self.assertTrue(is_workflow_file(".github/workflows/ai.yaml"))
        self.assertFalse(is_workflow_file("workflows/ci.yml"))

    def test_env_file_detection(self):
        self.assertTrue(is_env_file(".env"))
        self.assertTrue(is_env_file("app/.env.local"))
        self.assertTrue(is_env_file(".env.production"))
        self.assertFalse(is_env_file(".env.example"))
        self.assertFalse(is_env_file(".env.sample"))
        self.assertFalse(is_env_file(".env.template"))
        self.assertFalse(is_env_file("environment.txt"))

    def test_walk_skips_generated_dirs_and_keeps_dotfiles(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, ".mcp.json", "{}")
            write(root, ".github/workflows/ci.yml", "name: CI\n")
            write(root, "src/app.py", "print(1)\n")
            write(root, "node_modules/pkg/index.js", "x")
            write(root, ".venv/bin/python", "x")
            write(root, "dist/bundle.js", "x")
            write(root, "big.py", "x" * 2000)
            entries = {e.path: e for e in walk_repo(root)}
            self.assertIn(".mcp.json", entries)
            self.assertIn(".github/workflows/ci.yml", entries)
            self.assertIn("src/app.py", entries)
            self.assertNotIn("node_modules/pkg/index.js", entries)
            self.assertNotIn(".venv/bin/python", entries)
            self.assertNotIn("dist/bundle.js", entries)
            self.assertIn("big.py", entries)

    def test_walk_ignore_patterns(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "AGENTS.md", "rules\n")
            write(root, "sub/AGENTS.md", "rules\n")
            entries = {e.path for e in walk_repo(root, ["sub/**"])}
            self.assertIn("AGENTS.md", entries)
            self.assertNotIn("sub/AGENTS.md", entries)

    def test_secret_scan_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cases = {
                "src/app.py": ("TOKEN = 'x'\n", True),
                ".env": ("A=1\n", True),
                "AGENTS.md": ("rules\n", True),
                "README.md": ("docs\n", False),
                "package-lock.json": ("{}", False),
                "dist/app.js": ("x", False),
                ".claude/settings.json": ("{}", True),
                ".github/workflows/ci.yml": ("name: CI\n", True),
                "config.yaml": ("a: 1\n", True),
                "image.png": ("x", False),
            }
            for rel, (text, expected) in cases.items():
                write(root, rel, text)
                entry = FileEntry(path=rel, abspath=root / rel, size=(root / rel).stat().st_size)
                with self.subTest(rel=rel):
                    self.assertEqual(should_secret_scan(entry), expected)
            # Binary content is skipped even with a code extension.
            target = root / "src" / "binary.py"
            target.write_bytes(b"\x00\x01\x02" + b"a" * 20)
            entry = FileEntry(path="src/binary.py", abspath=target, size=target.stat().st_size)
            self.assertFalse(should_secret_scan(entry))

    def test_secret_scan_skips_large_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "big.py"
            target.write_text("x = 1\n", encoding="utf-8")
            entry = FileEntry(path="big.py", abspath=target, size=600_000)
            self.assertFalse(should_secret_scan(entry))

    def test_test_or_fixture_path(self):
        self.assertTrue(is_test_or_fixture_path("tests/test_a.py"))
        self.assertTrue(is_test_or_fixture_path("docs/guide.md"))
        self.assertTrue(is_test_or_fixture_path("examples/demo.py"))
        self.assertFalse(is_test_or_fixture_path("src/main.py"))

    def test_read_text_handles_missing_and_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            text_file = write(root, "a.txt", "hello\n")
            entry = FileEntry(path="a.txt", abspath=text_file, size=text_file.stat().st_size)
            self.assertEqual(entry.read_text().splitlines(), ["hello"])
            bin_file = root / "b.bin"
            bin_file.write_bytes(b"\x00abc")
            entry = FileEntry(path="b.bin", abspath=bin_file, size=bin_file.stat().st_size)
            self.assertIsNone(entry.read_text())
            entry = FileEntry(path="missing", abspath=root / "missing", size=1)
            self.assertIsNone(entry.read_text())


if __name__ == "__main__":
    unittest.main()
