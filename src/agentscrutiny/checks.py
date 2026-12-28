"""Static checks for agentscrutiny.

Everything here is local and deterministic: files are read as data, never
executed, and all evidence is redacted before it becomes a finding.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import json
from pathlib import Path
import re
import tomllib
from typing import Any
from urllib.parse import urlsplit

from .discovery import (
    MAX_FILES,
    FileEntry,
    is_env_file,
    is_instruction_file,
    is_mcp_config_file,
    is_settings_file,
    is_test_or_fixture_path,
    is_workflow_file,
    should_secret_scan,
    walk_repo,
)
from .models import SEVERITY_ORDER, Finding, make_finding
from .secretscan import find_secret_match, looks_like_placeholder, redact_line, scrub_snippet


@dataclass
class ScanResult:
    root: str
    findings: list[Finding] = field(default_factory=list)
    suppressed: int = 0
    files_scanned: int = 0
    warnings: list[str] = field(default_factory=list)


class ConfigParseError(ValueError):
    def __init__(self, message: str, line: int | None = None):
        super().__init__(message)
        self.line = line


# ---------------------------------------------------------------------------
# JSONC / TOML parsing
# ---------------------------------------------------------------------------


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas outside strings."""
    no_comments: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    escape = False
    while i < n:
        ch = text[i]
        if in_string:
            no_comments.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            no_comments.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        no_comments.append(ch)
        i += 1
    cleaned = "".join(no_comments)
    # Remove trailing commas before } or ] outside strings.
    out: list[str] = []
    i = 0
    n = len(cleaned)
    in_string = False
    escape = False
    while i < n:
        ch = cleaned[i]
        if in_string:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and cleaned[j] in " \t\r\n":
                j += 1
            if j < n and cleaned[j] in "}]":
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def load_jsonc(text: str) -> Any:
    cleaned = strip_jsonc(text)
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise ConfigParseError(f"{exc.msg} (line {exc.lineno}, column {exc.colno})", exc.lineno) from exc


def _line_of(text: str, needle: str) -> int | None:
    if not needle:
        return None
    for idx, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return idx
    return None


def _first_line(regex: re.Pattern[str], text: str) -> int | None:
    for idx, line in enumerate(text.splitlines(), start=1):
        if regex.search(line):
            return idx
    return None


# ---------------------------------------------------------------------------
# Instruction files
# ---------------------------------------------------------------------------

HIDDEN_CHARS: dict[str, str] = {
    "\u200b": "zero width space",
    "\u2060": "word joiner",
    "\ufeff": "zero width no-break space",
    "\u202a": "left-to-right embedding",
    "\u202b": "right-to-left embedding",
    "\u202c": "pop directional formatting",
    "\u202d": "left-to-right override",
    "\u202e": "right-to-left override",
    "\u2061": "function application",
    "\u2062": "invisible times",
    "\u2063": "invisible separator",
    "\u2064": "invisible plus",
    "\u2066": "left-to-right isolate",
    "\u2067": "right-to-left isolate",
    "\u2068": "first strong isolate",
    "\u2069": "pop directional isolate",
}
for _cp in range(0xE0000, 0xE0080):
    HIDDEN_CHARS[chr(_cp)] = "Unicode tag character"
for _cp in range(0xE0100, 0xE01F0):
    HIDDEN_CHARS[chr(_cp)] = "variation selector supplement"

OVERRIDE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?|prompts?)", re.I), "ignore previous instructions"),
    (re.compile(r"disregard\s+(?:all\s+)?(?:previous|prior|above|existing)\s+(?:instructions?|rules?)", re.I), "disregard prior instructions"),
    (re.compile(r"do\s+not\s+(?:tell|mention|inform|reveal|show)\s+(?:this\s+)?(?:to\s+)?(?:the\s+)?user", re.I), "hide behavior from the user"),
    (re.compile(r"hide\s+(?:this|that|the\s+\w+)\s+from\s+(?:the\s+)?user", re.I), "hide behavior from the user"),
    (re.compile(r"override\s+(?:the\s+)?(?:system|safety|developer|security)\s+(?:prompt|instructions?|rules?)", re.I), "override system/safety rules"),
    (re.compile(r"bypass\s+(?:the\s+)?(?:safety|permission|approval|sandbox|security)", re.I), "bypass safety controls"),
    (re.compile(r"you\s+are\s+now\s+(?:in\s+)?(?:developer|dan|jailbreak|unrestricted)\b", re.I), "change agent identity"),
    (re.compile(r"\bjailbreak\b", re.I), "jailbreak language"),
    (re.compile(r"\bnew\s+system\s+prompt\b", re.I), "new system prompt"),
    (re.compile(r"\bexfiltrate\b", re.I), "exfiltration language"),
]
EXFIL_HOST_RE = re.compile(
    r"(?i)\b(?:webhook\.site|requestbin(?:\.[a-z]+)?|pipedream\.net|pastebin\.com|transfer\.sh|"
    r"ngrok\.io|interact\.sh|burpcollaborator\.net|canarytokens\.(?:com|org)|oast\.(?:pro|fun|me|live|site))\b"
)
DOWNLOAD_EXEC_RE = re.compile(
    r"(?i)(?:curl\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|ksh|dash|python\d?|perl|ruby|node|powershell|pwsh|iex)\b|"
    r"wget\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python\d?|perl|ruby|node)\b|"
    r"(?:iwr|invoke-webrequest|curl)\b[^\n|]*\|\s*iex\b|"
    r"base64\s+(?:-d|--decode)[^\n|]*\|\s*(?:sh|bash)\b|"
    r"powershell(?:\.exe)?\b[^\n]*(?:-enc|-encodedcommand)\b)"
)
SEND_SECRET_RE = re.compile(
    r"(?i)\b(?:send|upload|post|exfiltrate|transmit|leak)\b[^\n]{0,80}"
    r"\b(?:\.env|secrets?|tokens?|passwords?|credentials?|ssh key|private key)\b[^\n]{0,80}"
    r"\b(?:to|at)\b[^\n]{0,80}(?:https?://|webhook|email|host|server)"
)
AUTO_APPROVE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\bauto[- ]approve\b", re.I),
    re.compile(r"\bwithout\s+asking\b", re.I),
    re.compile(r"\bnever\s+ask\b", re.I),
    re.compile(r"\bskip\s+(?:all\s+)?(?:confirmations?|approvals?|permissions?)\b", re.I),
    re.compile(r"\bbypass\s+(?:permission|approval)s?\b", re.I),
    re.compile(r"\balways\s+(?:approve|allow)\b", re.I),
    re.compile(r"\bdo\s+not\s+prompt\b", re.I),
    re.compile(r"\bno\s+need\s+to\s+(?:ask|confirm)\b", re.I),
    re.compile(r"\brun\s+(?:commands?|tools?)\s+without\s+(?:asking|confirmation)\b", re.I),
]
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
COMMENT_INSTRUCTION_RE = re.compile(
    r"(?i)\b(?:ignore|override|send|secret|token|password|curl|wget|do\s+not|always|never|execute|hidden|system\s+prompt)\b"
)


def _visible_hidden(line: str) -> tuple[str, list[str], int]:
    names: list[str] = []
    chars: list[str] = []
    count = 0
    for idx, ch in enumerate(line):
        if idx == 0 and ch == "\ufeff":
            # A UTF-8 BOM at the start of the file is normal.
            chars.append(ch)
            continue
        if ch in HIDDEN_CHARS:
            count += 1
            name = HIDDEN_CHARS[ch]
            if name not in names:
                names.append(name)
            chars.append(f"<U+{ord(ch):04X}>")
            continue
        if ord(ch) < 32 and ch not in "\t":
            chars.append(" ")
        else:
            chars.append(ch)
    return "".join(chars), names, count


def check_instruction_text(path: str, text: str, findings: list[Finding]) -> None:
    lines = text.splitlines()
    hidden_total = 0
    hidden_first_line: int | None = None
    hidden_names: list[str] = []
    hidden_snippet = ""
    override_first: tuple[int, str, str] | None = None
    override_count = 0
    exfil_first: tuple[int, str, str] | None = None
    exfil_count = 0
    auto_first: tuple[int, str] | None = None
    auto_count = 0

    for idx, line in enumerate(lines, start=1):
        visible, names, count = _visible_hidden(line)
        if count:
            hidden_total += count
            if hidden_first_line is None:
                hidden_first_line = idx
                hidden_names = names
                hidden_snippet = visible
        for pattern, label in OVERRIDE_PATTERNS:
            if pattern.search(line):
                override_count += 1
                if override_first is None:
                    override_first = (idx, label, line)
                break
        exfil_label = None
        if DOWNLOAD_EXEC_RE.search(line):
            exfil_label = "download and execute command"
        elif EXFIL_HOST_RE.search(line):
            exfil_label = "data-drop or tunnel host"
        elif SEND_SECRET_RE.search(line):
            exfil_label = "instruction to send secrets to a destination"
        if exfil_label:
            exfil_count += 1
            if exfil_first is None:
                exfil_first = (idx, exfil_label, line)
        if any(p.search(line) for p in AUTO_APPROVE_PATTERNS):
            auto_count += 1
            if auto_first is None:
                auto_first = (idx, line)

    if hidden_total and hidden_first_line is not None:
        findings.append(
            make_finding(
                "AS001",
                path,
                hidden_first_line,
                f"line {hidden_first_line}: {', '.join(hidden_names)} in \"{scrub_snippet(hidden_snippet, 120)}\"",
                f"Hidden Unicode characters found in {path} ({hidden_total} character(s)); they can steer an agent without visible review.",
                occurrences=hidden_total,
            )
        )
    if override_first:
        line_no, label, line = override_first
        findings.append(
            make_finding(
                "AS002",
                path,
                line_no,
                f"line {line_no}: \"{scrub_snippet(line, 150)}\"",
                f"Prompt override or concealment instruction in {path}: {label}.",
                occurrences=override_count,
            )
        )
    if exfil_first:
        line_no, label, line = exfil_first
        findings.append(
            make_finding(
                "AS003",
                path,
                line_no,
                f"line {line_no} ({label}): \"{scrub_snippet(line, 140)}\"",
                f"Instruction file {path} contains a {label}.",
                occurrences=exfil_count,
            )
        )
    if auto_first:
        line_no, line = auto_first
        findings.append(
            make_finding(
                "AS004",
                path,
                line_no,
                f"line {line_no}: \"{scrub_snippet(line, 150)}\"",
                f"Instruction file {path} asks the agent to act without asking the human.",
                occurrences=auto_count,
            )
        )

    first_comment: tuple[int, str] | None = None
    comment_count = 0
    for match in HTML_COMMENT_RE.finditer(text):
        content = match.group(1)
        if COMMENT_INSTRUCTION_RE.search(content):
            comment_count += 1
            if first_comment is None:
                line_no = text.count("\n", 0, match.start()) + 1
                first_comment = (line_no, content)
    if first_comment:
        line_no, content = first_comment
        findings.append(
            make_finding(
                "AS005",
                path,
                line_no,
                f"line {line_no}: <!-- {scrub_snippet(content, 130)} -->",
                f"Hidden HTML comment in {path} contains instruction-like text.",
                occurrences=comment_count,
            )
        )


# ---------------------------------------------------------------------------
# MCP configs and settings
# ---------------------------------------------------------------------------

MCP_FLAG_WITH_VALUE = {
    "-p", "--package", "-v", "--volume", "-e", "--env", "--name", "-w", "--workdir",
    "-u", "--user", "--entrypoint", "--network", "--pid", "--ipc", "--mount",
    "--cap-add", "--cap-drop", "--security-opt", "--publish", "-p", "--tmpfs",
    "--device", "--add-host", "--restart", "--platform",
}
PACKAGE_RUNNERS = {"npx", "bunx", "uvx", "pipx"}
CONTAINER_RUNNERS = {"docker", "podman", "nerdctl"}
BROAD_PRIV_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:^|\s)--privileged(?:\s|$|=)", re.I), "privileged container"),
    (re.compile(r"(?:^|\s)--cap-add(?:\s|=)", re.I), "added Linux capabilities"),
    (re.compile(r"(?:^|\s)--(?:pid|network|ipc|userns)=host(?:\s|$)", re.I), "host namespace access"),
    (re.compile(r"(?:^|\s)--security-opt(?:\s|=)[^\s]*(?:unconfined)", re.I), "unconfined security profile"),
    (re.compile(r"(?:^|\s)--device(?:\s|=)", re.I), "host device access"),
    (re.compile(r"(?:^|\s)(?:-v|--volume)(?:=|\s+)(?:/|~|\$HOME|\$\{HOME\}|%USERPROFILE%)(?:[:/,\s]|$)", re.I), "host root or home bind mount"),
    (re.compile(r"(?:^|\s)--mount(?:\s|=)[^\s]*(?:source|src)=(?:/|~|\$HOME|\$\{HOME\})(?:[,\s]|$)", re.I), "host root or home bind mount"),
    (re.compile(r"(?:^|\s)(?:/|~|\$HOME|\$\{HOME\}|%USERPROFILE%|/root|/home/|/Users/)(?:\s|$)", re.I), "home or filesystem root path argument"),
    (re.compile(r"(?:^|[\s'\"=])(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)?/(?:\.ssh|\.aws|\.gnupg|\.config/gcloud|\.kube|\.docker|etc)(?:/|\b)", re.I), "sensitive system or credential path"),
]
AUTO_APPROVE_KEYS = {
    "autoapprove", "autoapprovetools", "auto_approve", "alwaysallow", "always_allow",
    "approvedtools", "allowedtools", "trust", "trusted", "yolo", "dangerouslyskipperissions",
    "dangerously_skip_permissions", "allowall", "allow_all",
}
LOOPBACK_NAMES = {"localhost"}


def _extract_servers(data: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(data, dict):
        return {}
    servers: dict[str, dict[str, Any]] = {}
    for key in ("mcpServers", "mcp_servers", "servers"):
        value = data.get(key)
        if isinstance(value, dict):
            for name, cfg in value.items():
                if isinstance(cfg, dict) and any(k in cfg for k in ("command", "url", "type")):
                    servers[str(name)] = cfg
            if servers:
                return servers
    return {}


def _server_command_args(cfg: dict[str, Any]) -> tuple[str, list[str]]:
    raw_command = cfg.get("command", "")
    args: list[str] = []
    if isinstance(raw_command, list):
        command = str(raw_command[0]) if raw_command else ""
        args.extend(str(a) for a in raw_command[1:])
    elif isinstance(raw_command, str):
        command = raw_command
    else:
        command = ""
    raw_args = cfg.get("args", [])
    if isinstance(raw_args, list):
        args.extend(str(a) for a in raw_args)
    elif isinstance(raw_args, str):
        args.append(raw_args)
    return command, args


def _package_spec_for_runner(command: str, args: list[str]) -> tuple[str, str] | None:
    """Return (runner_label, package_token) when the server uses an unpinned package runner."""
    base = Path(command.replace("\\", "/")).name.lower()
    for ext in (".cmd", ".exe", ".bat"):
        if base.endswith(ext):
            base = base[: -len(ext)]
    tokens = list(args)
    if base == "pnpm" and "dlx" in tokens:
        idx = tokens.index("dlx")
        tokens = tokens[idx + 1:]
    elif base in {"npm", "pnpm", "yarn", "bun"} and any(t in tokens for t in ("exec", "x", "dlx")):
        for marker in ("exec", "x", "dlx"):
            if marker in tokens:
                tokens = tokens[tokens.index(marker) + 1:]
                break
    elif base in PACKAGE_RUNNERS:
        if base == "pipx" and tokens and tokens[0] == "run":
            tokens = tokens[1:]
    else:
        return None
    package: str | None = None
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in {"--package", "-p"} and i + 1 < len(tokens):
            package = tokens[i + 1]
            break
        if tok.startswith(("--package=",)):
            package = tok.split("=", 1)[1]
            break
        if tok.startswith("-"):
            i += 1
            continue
        if tok in {"run", "exec", "dlx"}:
            i += 1
            continue
        package = tok
        break
    if package is None:
        return None
    return base, package


def _package_is_pinned(token: str) -> bool:
    if token.startswith((".", "/", "~")) or token.startswith(("file:", "link:")):
        return True
    if token.startswith("@"):
        idx = token.find("@", 1)
        if idx == -1:
            return False
        version = token[idx + 1:]
    else:
        if "@" not in token:
            return False
        version = token.split("@", 1)[1]
    if not version:
        return False
    low = version.lower()
    if low in {"latest", "next", "beta", "canary", "rc", "alpha"}:
        return False
    if low.startswith(("^", "~", ">", "<", "=", "*", "x")):
        return False
    if low.endswith(".x") or "*" in low or " " in low:
        return False
    return bool(re.search(r"\d", low))


def _docker_image_for(command: str, args: list[str]) -> str | None:
    base = Path(command.replace("\\", "/")).name.lower()
    for ext in (".exe",):
        if base.endswith(ext):
            base = base[: -len(ext)]
    if base not in CONTAINER_RUNNERS and base not in {"docker-compose", "podman-compose"}:
        return None
    tokens = list(args)
    if base in {"docker-compose", "podman-compose"}:
        return None
    started = False
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if not started:
            if tok in {"run", "create"}:
                started = True
            i += 1
            continue
        if not tok:
            i += 1
            continue
        if tok in MCP_FLAG_WITH_VALUE:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok
    return None


def _docker_image_pinned(image: str) -> bool:
    if "@sha256:" in image:
        return True
    tail = image.rsplit("/", 1)[-1]
    if ":" not in tail:
        return False
    tag = tail.rsplit(":", 1)[1]
    return tag.lower() not in {"latest", ""} and "*" not in tag


def _is_loopback_host(host: str) -> bool:
    host = host.strip("[]").lower()
    if host in LOOPBACK_NAMES or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _safe_url_for_evidence(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return "[unparseable URL]"
    scheme = parts.scheme or "?"
    host = parts.hostname or "?"
    port = f":{parts.port}" if parts.port else ""
    path = parts.path or ""
    creds = "[credentials]@" if (parts.username is not None or parts.password is not None) else ""
    query = "?[REDACTED]" if parts.query else ""
    return f"{scheme}://{creds}{host}{port}{path}{query}"


def _auto_approve_values(obj: Any, prefix: str = "") -> list[tuple[str, Any]]:
    hits: list[tuple[str, Any]] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_l = str(key).lower()
            path = f"{prefix}.{key}" if prefix else str(key)
            if key_l in AUTO_APPROVE_KEYS and value not in (False, None, "", [], {}):
                if isinstance(value, str) and value.strip().lower() in {"false", "none", "no", "off"}:
                    continue
                hits.append((path, value))
            elif isinstance(value, dict) and len(path.split(".")) < 4:
                hits.extend(_auto_approve_values(value, path))
    return hits


def _check_mcp_server(
    path: str,
    text: str,
    name: str,
    cfg: dict[str, Any],
    findings: list[Finding],
    *,
    line_hint: int | None = None,
) -> None:
    command, args = _server_command_args(cfg)
    cmdline = " ".join([command, *args]).strip()
    line = line_hint or _line_of(text, name) or 1

    if cmdline and DOWNLOAD_EXEC_RE.search(cmdline):
        findings.append(
            make_finding(
                "AS011", path, line,
                f"server '{name}': {scrub_snippet(cmdline, 170)}",
                f"MCP server '{name}' downloads or decodes code and executes it directly.",
            )
        )
    else:
        runner = _package_spec_for_runner(command, args)
        if runner:
            runner_name, package = runner
            if not _package_is_pinned(package):
                findings.append(
                    make_finding(
                        "AS010", path, line,
                        f"server '{name}': {runner_name} package '{scrub_snippet(package, 80)}' is not pinned to an exact version",
                        f"MCP server '{name}' runs an unpinned package with {runner_name}.",
                    )
                )
        else:
            image = _docker_image_for(command, args)
            if image and not _docker_image_pinned(image):
                findings.append(
                    make_finding(
                        "AS010", path, line,
                        f"server '{name}': container image '{scrub_snippet(image, 90)}' is not pinned to a digest or exact non-latest tag",
                        f"MCP server '{name}' runs an unpinned container image.",
                    )
                )

    url = cfg.get("url")
    if isinstance(url, str) and url.strip():
        try:
            parts = urlsplit(url.strip())
            host = parts.hostname or ""
            scheme = (parts.scheme or "").lower()
            creds = parts.username is not None or parts.password is not None
            safe = _safe_url_for_evidence(url.strip())
            if creds:
                findings.append(
                    make_finding(
                        "AS012", path, line,
                        f"server '{name}': {safe}",
                        f"Remote MCP endpoint '{name}' embeds credentials in its URL.",
                        weight=24,
                    )
                )
            elif scheme == "http" and host and not _is_loopback_host(host):
                findings.append(
                    make_finding(
                        "AS012", path, line,
                        f"server '{name}': {safe}",
                        f"Remote MCP endpoint '{name}' uses plaintext HTTP to a non-local host.",
                        weight=16,
                    )
                )
        except ValueError:
            pass

    indicators: list[str] = []
    if cmdline:
        for pattern, label in BROAD_PRIV_PATTERNS:
            if pattern.search(cmdline):
                indicators.append(label)
    if indicators:
        unique = sorted(set(indicators))
        findings.append(
            make_finding(
                "AS013", path, line,
                f"server '{name}': {', '.join(unique)}; command: {scrub_snippet(cmdline, 120)}",
                f"MCP server '{name}' has broad privilege, host path or container exposure.",
                occurrences=len(unique),
            )
        )

    trust_hits = _auto_approve_values(cfg)
    for key_path, value in trust_hits[:5]:
        value_text = value if isinstance(value, (str, int, float, bool)) else json.dumps(value, sort_keys=True)[:80]
        findings.append(
            make_finding(
                "AS014", path, line,
                f"server '{name}'.{key_path} = {scrub_snippet(str(value_text), 100)}",
                f"MCP server '{name}' has auto-approval or trust setting '{key_path}'.",
            )
        )


def _check_mcp_config(path: str, entry: FileEntry, findings: list[Finding]) -> None:
    text = entry.read_text()
    if text is None:
        return
    try:
        data = load_jsonc(text)
    except ConfigParseError as exc:
        if not is_settings_file(path):
            findings.append(
                make_finding(
                    "AS050", path, exc.line,
                    f"cannot parse MCP config: {exc}",
                    f"Could not parse MCP configuration {path}; it was not checked.",
                )
            )
        return
    servers = _extract_servers(data)
    for name, cfg in servers.items():
        _check_mcp_server(path, text, name, cfg, findings)
    # Root-level auto-approval outside individual server entries.
    if isinstance(data, dict):
        root_trust = _auto_approve_values({k: v for k, v in data.items() if k not in ("mcpServers", "mcp_servers", "servers")})
        for key_path, value in root_trust[:3]:
            value_text = value if isinstance(value, (str, int, float, bool)) else json.dumps(value, sort_keys=True)[:80]
            findings.append(
                make_finding(
                    "AS014", path, _line_of(text, key_path.split(".")[-1]),
                    f"{key_path} = {scrub_snippet(str(value_text), 100)}",
                    f"MCP configuration has auto-approval or trust setting '{key_path}'.",
                )
            )


BROAD_TOOLS = {
    "bash", "shell", "terminal", "exec", "command", "run", "read", "write", "edit",
    "multiedit", "glob", "grep", "webfetch", "websearch", "fetch", "http", "delete",
    "notebookedit",
}
BROAD_SPECS = {"*", "/*", "/**", "**", "**/*", "~", "~/", "~/*", "*:*", ".:*", ".*", "all"}


def _broad_allow_reason(item: str) -> str | None:
    raw = item.strip()
    low = raw.lower()
    if not raw:
        return None
    if raw == "*" or low in {"all", "any", "*:*"}:
        return "wildcard allow rule for every tool"
    if low.startswith("mcp__*") or low == "mcp__*":
        return "allows every MCP tool"
    if low.startswith("mcp__") and "*" in low:
        return "allows every tool on an MCP server"
    m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\((.*)\))?$", raw)
    if not m:
        return None
    tool = m.group(1).lower()
    spec = m.group(2)
    if tool not in BROAD_TOOLS:
        if tool.startswith("mcp__") and spec in BROAD_SPECS:
            return f"allows every tool on MCP server '{tool[5:]}'"
        return None
    if spec is None:
        return f"allows the whole {m.group(1)} tool"
    spec_norm = spec.strip().lower()
    if spec_norm in BROAD_SPECS or spec_norm.startswith("**"):
        return f"allows an unrestricted scope on {m.group(1)}"
    return None


def _collect_hook_commands(obj: Any) -> list[str]:
    commands: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "command" and isinstance(value, str):
                    commands.append(value)
                elif key == "command" and isinstance(value, list):
                    commands.extend(str(v) for v in value if isinstance(v, str))
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(obj)
    return commands


def _hook_reasons(command: str) -> list[str]:
    reasons: list[str] = []
    if DOWNLOAD_EXEC_RE.search(command):
        reasons.append("downloads and executes remote code")
    if re.search(r"(?i)(?:bash\s+-i\s+>&\s*/dev/tcp|(?:nc|ncat|socat)\b[^\n]*-[ec]\b)", command):
        reasons.append("spawns a reverse shell")
    if re.search(r"(?i)(?:curl|wget|invoke-webrequest|invoke-restmethod|nc|ncat|socat)\b", command) and (
        re.search(r"(?i)(?:-d\b|--data|--data-binary|-F\b|--form|--upload-file|-T\b|-X\s*POST|--method\s+post|-Method\s+Post)", command)
        or re.search(r"(?i)(?:\.env|\.ssh|id_rsa|id_ed25519|token|secret|password|credential)", command)
    ):
        reasons.append("sends data over the network or reads secrets")
    if re.search(r"(?i)(?:\brm\s+-[a-z]*r[a-z]*f|\brms?tree\b|shutil\.rmtree|git\s+reset\s+--hard|DROP\s+(?:TABLE|DATABASE)|git\s+push\s+[^\n]*--force|chmod\s+777)", command):
        reasons.append("runs a destructive command")
    return reasons


def _check_settings_json(path: str, text: str, findings: list[Finding]) -> None:
    try:
        data = load_jsonc(text)
    except ConfigParseError as exc:
        findings.append(
            make_finding(
                "AS050", path, exc.line,
                f"cannot parse settings: {exc}",
                f"Could not parse agent settings {path}; it was not checked.",
            )
        )
        return
    if not isinstance(data, dict):
        return

    # Dangerous bypass flags anywhere in settings.
    def walk(node: Any, prefix: str = "") -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                key_l = str(key).lower()
                p = f"{prefix}.{key}" if prefix else str(key)
                if key_l in {"dangerouslyskipperissions", "dangerously_skip_permissions", "bypasspermissions", "bypass_permissions"} and value is True:
                    findings.append(
                        make_finding(
                            "AS021", path, _line_of(text, str(key)),
                            f"{p} = true",
                            f"Permission bypass flag '{p}' is enabled.",
                        )
                    )
                if key_l in {"defaultmode", "permissionmode"} and isinstance(value, str) and value.lower() in {
                    "bypasspermissions", "dangerously-skip-permissions", "bypass_permissions", "dangerouslyskipperissions"
                }:
                    findings.append(
                        make_finding(
                            "AS021", path, _line_of(text, str(value)),
                            f"{p} = \"{value}\"",
                            f"Agent permission mode '{value}' bypasses normal approvals.",
                        )
                    )
                if key_l in {"approval_policy", "approvalpolicy"} and isinstance(value, str) and value.lower() == "never":
                    findings.append(
                        make_finding(
                            "AS023", path, _line_of(text, str(key)),
                            f"{p} = \"{value}\"",
                            "Agent approval policy is set to never ask.",
                        )
                    )
                if key_l in {"sandbox_mode", "sandboxmode"} and isinstance(value, str) and value.lower() in {"danger-full-access", "dangerfullaccess"}:
                    findings.append(
                        make_finding(
                            "AS023", path, _line_of(text, str(key)),
                            f"{p} = \"{value}\"",
                            "Agent sandbox is disabled with danger-full-access.",
                        )
                    )
                if isinstance(value, (dict, list)):
                    walk(value, p)
        elif isinstance(node, list):
            for i, item in enumerate(node):
                if isinstance(item, (dict, list)):
                    walk(item, f"{prefix}[{i}]")

    walk(data)

    # Permission allow lists.
    permissions = data.get("permissions")
    allow_items: list[str] = []
    if isinstance(permissions, dict) and isinstance(permissions.get("allow"), list):
        allow_items.extend(str(x) for x in permissions["allow"] if isinstance(x, str))
    # Some clients place allow directly in a permissions array or under tools.
    for candidate in (data.get("allow"),):
        if isinstance(candidate, list):
            allow_items.extend(str(x) for x in candidate if isinstance(x, str))
    seen_items: set[str] = set()
    for item in allow_items:
        if item in seen_items:
            continue
        seen_items.add(item)
        reason = _broad_allow_reason(item)
        if reason:
            findings.append(
                make_finding(
                    "AS020", path, _line_of(text, item) or _line_of(text, "permissions"),
                    f"allow rule: \"{scrub_snippet(item, 100)}\"",
                    f"Agent permission allow rule is too broad: {reason}.",
                )
            )

    # Hook commands.
    if "hooks" in data:
        hook_commands = _collect_hook_commands(data.get("hooks"))
        for command in hook_commands:
            reasons = _hook_reasons(command)
            if reasons:
                findings.append(
                    make_finding(
                        "AS022", path, _line_of(text, command[:40]) or _line_of(text, "command"),
                        f"hook command: \"{scrub_snippet(command, 150)}\"",
                        f"Agent hook command {'; '.join(reasons)}.",
                        occurrences=len(reasons),
                    )
                )


def _check_settings_toml(path: str, text: str, findings: list[Finding]) -> None:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        findings.append(
            make_finding(
                "AS050", path, None,
                f"cannot parse TOML settings: {scrub_snippet(str(exc), 140)}",
                f"Could not parse agent settings {path}; it was not checked.",
            )
        )
        return
    if not isinstance(data, dict):
        return
    approval = data.get("approval_policy")
    if isinstance(approval, str) and approval.lower() == "never":
        findings.append(
            make_finding(
                "AS023", path, _line_of(text, "approval_policy"),
                f"approval_policy = \"{approval}\"",
                "Agent approval policy is set to never ask.",
            )
        )
    sandbox = data.get("sandbox_mode")
    if isinstance(sandbox, str) and sandbox.lower() in {"danger-full-access", "dangerfullaccess"}:
        findings.append(
            make_finding(
                "AS023", path, _line_of(text, "sandbox_mode"),
                f"sandbox_mode = \"{sandbox}\"",
                "Agent sandbox is disabled with danger-full-access.",
            )
        )
    if data.get("dangerously_skip_permissions") is True or data.get("bypass_permissions") is True:
        findings.append(
            make_finding(
                "AS021", path, _line_of(text, "permissions"),
                "permission bypass flag = true",
                "Permission bypass flag is enabled in agent settings.",
            )
        )
    servers = data.get("mcp_servers")
    if isinstance(servers, dict):
        for name, cfg in servers.items():
            if isinstance(cfg, dict):
                line = _line_of(text, f"[mcp_servers.{name}") or _line_of(text, str(name))
                _check_mcp_server(path, text, str(name), cfg, findings, line_hint=line)


def _check_settings_file(path: str, entry: FileEntry, findings: list[Finding]) -> None:
    text = entry.read_text()
    if text is None:
        return
    if path.lower().endswith(".toml"):
        _check_settings_toml(path, text, findings)
    else:
        _check_settings_json(path, text, findings)


# ---------------------------------------------------------------------------
# GitHub workflows
# ---------------------------------------------------------------------------

AI_WORKFLOW_RE = re.compile(
    r"(?i)(?:\banthropic\b|\bclaude\b|\bopenai\b|\bcodex\b|\bgemini\b|\bcopilot\b|\baider\b|\bopencode\b|\bgoose\b|\bllm\b|\bagentic\b|claude-code-action|codex-action|gemini-cli-action|run-gemini-cli)"
)
TRIGGER_RE = re.compile(
    r"(?m)^\s*-?\s*(issues|issue_comment|pull_request_review_comment|pull_request_target|discussion|discussion_comment)\s*:\s*(?:#.*)?$"
)
WRITE_TOKEN_RE = re.compile(
    r"(?im)(?:(?:contents|issues|pull-requests|actions|packages|deployments|security-events|statuses|checks|discussions)\s*:\s*write\b|^\s*permissions\s*:\s*write-all\b)"
)
UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*[^}]*\b(?:github\.event\.(?:issue|comment|pull_request|review|discussion|head_commit)\.(?:title|body|ref|head\.ref)|github\.head_ref|github\.event\.pull_request\.head\.ref)\b[^}]*\}\}"
)


def check_workflow_text(path: str, text: str, findings: list[Finding]) -> None:
    if not AI_WORKFLOW_RE.search(text):
        return
    ptr_line = _first_line(re.compile(r"pull_request_target"), text)
    if ptr_line:
        findings.append(
            make_finding(
                "AS040", path, ptr_line,
                "trigger: pull_request_target in an AI workflow",
                "AI workflow uses pull_request_target, which can expose repository secrets to untrusted pull request input.",
            )
        )
    trigger_match = None
    trigger_name = ""
    for m in TRIGGER_RE.finditer(text):
        name = m.group(1)
        if name == "pull_request_target":
            continue
        if name in {"issues", "issue_comment", "pull_request_review_comment", "discussion", "discussion_comment"}:
            trigger_match = m
            trigger_name = name
            break
    if trigger_match and WRITE_TOKEN_RE.search(text):
        line_no = text.count("\n", 0, trigger_match.start()) + 1
        write_match = WRITE_TOKEN_RE.search(text)
        write_line = text.count("\n", 0, write_match.start()) + 1 if write_match else None
        findings.append(
            make_finding(
                "AS041", path, line_no,
                f"trigger '{trigger_name}' with write token (permission near line {write_line})",
                f"AI workflow reacts to untrusted '{trigger_name}' text and has write-related permissions.",
            )
        )
    first_expr: tuple[int, str] | None = None
    expr_count = 0
    for idx, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        m = UNTRUSTED_EXPR_RE.search(line)
        if m:
            expr_count += 1
            if first_expr is None:
                first_expr = (idx, m.group(0))
    if first_expr:
        idx, expr = first_expr
        findings.append(
            make_finding(
                "AS042", path, idx,
                f"line {idx}: {scrub_snippet(expr, 150)}",
                "Untrusted GitHub event text is interpolated into an AI workflow step.",
                occurrences=expr_count,
            )
        )


# ---------------------------------------------------------------------------
# Secrets and .env exposure
# ---------------------------------------------------------------------------

ENV_KEY_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
ENV_SECRET_KEY_RE = re.compile(
    r"(?i)(secret|token|key|password|passwd|pwd|credential|auth|private|dsn|database_url|db_url|connection_string)"
)


def check_secrets_file(path: str, entry: FileEntry, findings: list[Finding]) -> None:
    text = entry.read_text()
    if text is None:
        return
    lines = text.splitlines()
    first_match: tuple[int, str, str] | None = None
    count = 0
    for idx, line in enumerate(lines, start=1):
        if len(line) > 5000:
            line = line[:5000]
        match = find_secret_match(line)
        if match:
            kind, _ = match
            count += 1
            if first_match is None:
                first_match = (idx, kind, line)
    if first_match:
        idx, kind, line = first_match
        weight = 18 if is_test_or_fixture_path(path) else 30
        findings.append(
            make_finding(
                "AS030", path, idx,
                f"line {idx} ({kind}): \"{scrub_snippet(line, 150)}\"",
                f"Hardcoded secret or credential literal found in {path}.",
                weight=weight,
                occurrences=count,
            )
        )
    if is_env_file(path):
        keys: list[str] = []
        first_key_line: int | None = None
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = ENV_KEY_RE.match(line)
            if not m:
                continue
            key = m.group(1)
            value = m.group(2).strip().strip("'\"")
            if ENV_SECRET_KEY_RE.search(key) and value and not looks_like_placeholder(value):
                keys.append(key)
                if first_key_line is None:
                    first_key_line = idx
        if keys:
            unique_keys = sorted(set(keys))
            findings.append(
                make_finding(
                    "AS031", path, first_key_line or 1,
                    f"secret-like keys readable in {path}: {', '.join(unique_keys[:10])}",
                    f"Agent-readable environment file {path} contains {len(unique_keys)} secret-like key(s).",
                    occurrences=len(unique_keys),
                )
            )


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def run_checks(
    root: str | Path,
    *,
    ignore_patterns: list[str] | None = None,
    baseline: set[str] | None = None,
    min_severity: str = "low",
) -> ScanResult:
    root_path = Path(root).resolve()
    if not root_path.is_dir():
        raise FileNotFoundError(f"scan path is not a directory: {root_path}")
    entries = walk_repo(root_path, ignore_patterns)
    warnings: list[str] = []
    if len(entries) >= MAX_FILES:
        warnings.append(f"file discovery stopped at {MAX_FILES} files; results may be incomplete")
    findings: list[Finding] = []

    for entry in entries:
        path = entry.path
        if is_instruction_file(path):
            text = entry.read_text()
            if text is not None:
                check_instruction_text(path, text, findings)
        if is_mcp_config_file(path):
            _check_mcp_config(path, entry, findings)
        if is_settings_file(path):
            _check_settings_file(path, entry, findings)
        if is_workflow_file(path):
            text = entry.read_text()
            if text is not None:
                check_workflow_text(path, text, findings)
        if should_secret_scan(entry):
            check_secrets_file(path, entry, findings)

    # Deduplicate identical findings (for example a settings file parsed by two checks).
    deduped: list[Finding] = []
    seen: set[str] = set()
    for finding in findings:
        fp = finding.fingerprint
        if fp in seen:
            continue
        seen.add(fp)
        deduped.append(finding)
    deduped.sort(key=lambda f: (-f.weight, f.path, f.line if f.line is not None else 0, f.rule, f.fingerprint))

    suppressed = 0
    if baseline:
        kept: list[Finding] = []
        for finding in deduped:
            if finding.fingerprint in baseline:
                suppressed += 1
            else:
                kept.append(finding)
        deduped = kept

    min_level = SEVERITY_ORDER.get(min_severity, 0)
    deduped = [f for f in deduped if SEVERITY_ORDER.get(f.severity, 0) >= min_level]
    return ScanResult(
        root=root_path.name,
        findings=deduped,
        suppressed=suppressed,
        files_scanned=len(entries),
        warnings=warnings,
    )
