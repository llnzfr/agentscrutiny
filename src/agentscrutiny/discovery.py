"""Bounded repository discovery and path classification."""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import os
from pathlib import Path
import re

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    "coverage",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    "vendor",
    "site-packages",
    "target",
    ".next",
    ".nuxt",
    ".cache",
    ".idea",
}
MAX_FILES = 20000
MAX_CONFIG_BYTES = 1_000_000
MAX_SECRET_SCAN_BYTES = 512_000

INSTRUCTION_NAMES = {
    "agents.md",
    "claude.md",
    "claude.local.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
}
INSTRUCTION_PATTERNS = (
    re.compile(r"^\.cursor/rules/[^/]+\.(?:mdc|md)$", re.I),
    re.compile(r"^\.claude/(?:commands|agents)/[^/]+\.md$", re.I),
    re.compile(r"^\.github/instructions/[^/]+\.md$", re.I),
    re.compile(r"^\.codex/prompts/[^/]+\.md$", re.I),
)
MCP_NAMES = {
    ".mcp.json",
    "mcp.json",
    "mcp_config.json",
    "claude_desktop_config.json",
    "mcp_servers.json",
}
MCP_PATTERNS = (
    re.compile(r"(^|/)\.cursor/mcp\.json$", re.I),
    re.compile(r"(^|/)\.vscode/mcp\.json$", re.I),
    re.compile(r"(^|/)\.claude/mcp\.json$", re.I),
    re.compile(r"(^|/)\.windsurf/mcp\.json$", re.I),
    re.compile(r"(^|/)\.gemini/settings\.json$", re.I),
    re.compile(r"(^|/)\.cursor/settings\.json$", re.I),
    re.compile(r"(^|/)mcp[-_][^/]*\.json$", re.I),
)
SETTINGS_FILES = {
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".cursor/cli.json",
    ".gemini/settings.json",
    ".codex/config.toml",
    ".codex/config.json",
    ".windsurf/settings.json",
}
WORKFLOW_PATTERN = re.compile(r"^\.github/workflows/[^/]+\.ya?ml$", re.I)
ENV_PATTERN = re.compile(r"^(?:\.env|\.env\.[^/]+)$", re.I)
ENV_TEMPLATE_SUFFIXES = {"example", "sample", "template", "dist", "defaults"}
SECRET_EXTENSIONS = {
    ".py",
    ".pyi",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".go",
    ".java",
    ".kt",
    ".kts",
    ".rb",
    ".php",
    ".cs",
    ".rs",
    ".sh",
    ".bash",
    ".ps1",
    ".json",
    ".jsonc",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".cnf",
    ".properties",
    ".env",
    ".pem",
    ".key",
    ".xml",
    ".tf",
    ".tfvars",
    ".npmrc",
    ".pypirc",
    ".netrc",
}
SECRET_FILENAMES = {"config", "credentials", "credentials.json", "id_rsa", "id_ed25519", ".npmrc", ".pypirc", ".netrc"}
SKIP_SECRET_BASENAMES = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "poetry.lock",
    "uv.lock",
    "cargo.lock",
    "go.sum",
    "composer.lock",
    "gemfile.lock",
}
SKIP_SECRET_DIRS = {
    "node_modules",
    "vendor",
    "dist",
    "build",
    "coverage",
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "third_party",
}


@dataclass
class FileEntry:
    path: str
    abspath: Path
    size: int
    _text: str | None = field(default=None, repr=False, compare=False)
    _loaded: bool = field(default=False, repr=False, compare=False)

    def read_text(self) -> str | None:
        if self._loaded:
            return self._text
        self._loaded = True
        try:
            if self.size > MAX_CONFIG_BYTES * 4:
                self._text = None
                return None
            raw = self.abspath.read_bytes()
            if b"\x00" in raw[:4096]:
                self._text = None
                return None
            self._text = raw.decode("utf-8", errors="replace")
        except OSError:
            self._text = None
        return self._text


def normalize_path(path: str) -> str:
    path = path.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path.lstrip("/")


def is_ignored(path: str, patterns: list[str]) -> bool:
    norm = normalize_path(path)
    base = norm.rsplit("/", 1)[-1]
    for pattern in patterns:
        pat = pattern.replace("\\", "/")
        if fnmatch.fnmatchcase(norm, pat):
            return True
        if "/" not in pat and fnmatch.fnmatchcase(base, pat):
            return True
    return False


def walk_repo(root: str | Path, ignore_patterns: list[str] | None = None) -> list[FileEntry]:
    root_path = Path(root).resolve()
    patterns = list(ignore_patterns or [])
    entries: list[FileEntry] = []
    for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and not any(part in SKIP_DIRS for part in (Path(dirpath) / d).relative_to(root_path).parts)
        )
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = full.relative_to(root_path).as_posix()
            if is_ignored(rel, patterns):
                continue
            try:
                if full.is_symlink():
                    continue
                st = full.stat()
            except OSError:
                continue
            if not full.is_file():
                continue
            entries.append(FileEntry(path=rel, abspath=full, size=st.st_size))
            if len(entries) >= MAX_FILES:
                return entries
    return entries


def is_instruction_file(path: str) -> bool:
    norm = normalize_path(path)
    name = norm.rsplit("/", 1)[-1].lower()
    if name in INSTRUCTION_NAMES:
        return True
    if norm.lower().endswith("/.github/copilot-instructions.md"):
        return True
    if norm.lower() == ".github/copilot-instructions.md":
        return True
    return any(p.search(norm) for p in INSTRUCTION_PATTERNS)


def is_mcp_config_file(path: str) -> bool:
    norm = normalize_path(path)
    name = norm.rsplit("/", 1)[-1].lower()
    if name in MCP_NAMES:
        return True
    return any(p.search(norm) for p in MCP_PATTERNS)


def is_settings_file(path: str) -> bool:
    return normalize_path(path) in SETTINGS_FILES


def is_workflow_file(path: str) -> bool:
    return bool(WORKFLOW_PATTERN.match(normalize_path(path)))


def is_env_file(path: str) -> bool:
    norm = normalize_path(path)
    name = norm.rsplit("/", 1)[-1]
    if not ENV_PATTERN.match(name):
        return False
    lower = name.lower()
    if lower == ".env":
        return True
    suffix = lower.split(".", 2)[2] if lower.count(".") >= 2 else ""
    return suffix not in ENV_TEMPLATE_SUFFIXES and not suffix.startswith("example")


def is_test_or_fixture_path(path: str) -> bool:
    norm = normalize_path(path).lower()
    parts = norm.split("/")
    if any(p in {"tests", "test", "__tests__", "fixtures", "testdata", "spec", "specs", "examples", "docs"} for p in parts[:-1]):
        return True
    name = parts[-1]
    return name.startswith("test_") or "_test." in name or ".test." in name or ".spec." in name


def should_secret_scan(entry: FileEntry) -> bool:
    norm = normalize_path(entry.path)
    parts = norm.split("/")
    name = parts[-1].lower()
    if any(p in SKIP_SECRET_DIRS for p in parts[:-1]):
        return False
    if name in SKIP_SECRET_BASENAMES or name.endswith((".min.js", ".min.css", ".map", ".lock")):
        return False
    if entry.size > MAX_SECRET_SCAN_BYTES or entry.size == 0:
        return False
    if b"\x00" in _head_bytes(entry.abspath):
        return False
    if is_instruction_file(norm) or is_mcp_config_file(norm) or is_settings_file(norm) or is_workflow_file(norm):
        return True
    if is_env_file(norm):
        return True
    if name in SECRET_FILENAMES:
        return True
    suffix = Path(name).suffix.lower()
    if suffix in {".md", ".rst", ".adoc"}:
        return False
    return suffix in SECRET_EXTENSIONS


def _head_bytes(path: Path, n: int = 4096) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(n)
    except OSError:
        return b""
