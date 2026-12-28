"""High-signal secret detection and redaction shared by agentscrutiny checks."""

from __future__ import annotations

import re

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("stripe_key", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b")),
]
GENERIC_SECRET_RE = re.compile(
    r"(?i)(?P<prefix>\b(?:(?:[a-z0-9]+[_-])*)(?:password|passwd|secret|api[_-]?key|apikey|"
    r"access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|token)\b\s*[:=]\s*['\"]?)"
    r"(?P<value>[^'\"\s,;#]{8,})"
)
PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:\$\{?|\{\{|<|%(?:s|d|\())|(?:none|null|true|false|undefined|changed?me|"
    r"placeholder|example|sample|dummy|fake|test|redacted|your[_-]|xxx+|\*{3,}|demo)"
)
ENV_REF_RE = re.compile(
    r"(?i)^(?:os\.(?:environ|getenv)|process\.env|env\.|environment\.variables|secrets\.|vault\.)"
)
DOC_EXAMPLE_RE = re.compile(r"(?i)example|placeholder|dummy|fake|redacted|your[_-]|xxxx|demo")


def looks_like_placeholder(value: str) -> bool:
    s = value.strip().strip("'\"")
    if not s or len(s) < 8:
        return True
    if PLACEHOLDER_RE.search(s) or ENV_REF_RE.search(s):
        return True
    if s[0] in "$%{<" or s.endswith(("}", ">")):
        return True
    if len(set(s)) <= 2:
        return True
    return False


def _provider_token_is_placeholder(token: str) -> bool:
    if len(set(token)) <= 2:
        return True
    if DOC_EXAMPLE_RE.search(token):
        return True
    # Synthetic tokens like ghp_aaaaaaaa... have a single repeated character in the body.
    body = re.split(r"[_\-]", token)[-1]
    if len(body) >= 8 and len(set(body)) <= 2:
        return True
    return False


def find_secret_match(line: str) -> tuple[str, str] | None:
    """Return (kind, matched_token) for the first secret-looking match."""
    for name, pattern in SECRET_PATTERNS:
        m = pattern.search(line)
        if m and not _provider_token_is_placeholder(m.group(0)):
            return name, m.group(0)
    m = GENERIC_SECRET_RE.search(line)
    if m:
        value = m.group("value").rstrip(";,)")
        if not looks_like_placeholder(value):
            has_letter = bool(re.search(r"[A-Za-z]", value))
            has_other = bool(re.search(r"[0-9_\-./+=]", value))
            if has_letter and has_other and len(value) >= 10:
                return "generic_assignment", value
    return None


def redact_line(line: str) -> str:
    """Remove any secret values from a line before it is stored as evidence."""
    out = line
    for _, pattern in SECRET_PATTERNS:
        def _sub_provider(match: re.Match[str]) -> str:
            if _provider_token_is_placeholder(match.group(0)):
                return match.group(0)
            return "[REDACTED]"
        out = pattern.sub(_sub_provider, out)

    def _sub_generic(match: re.Match[str]) -> str:
        value = match.group("value").rstrip(";,)")
        if looks_like_placeholder(value):
            return match.group(0)
        return match.group("prefix") + "[REDACTED]" + match.group("value")[len(value):]

    return GENERIC_SECRET_RE.sub(_sub_generic, out)


def scrub_snippet(text: str, limit: int = 180) -> str:
    """Collapse whitespace, redact secrets and cap length."""
    clean = " ".join(str(text).split())
    clean = redact_line(clean)
    if len(clean) > limit:
        clean = clean[: limit - 1] + "…"
    return clean
