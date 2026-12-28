"""Data models and rule definitions for agentscrutiny."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from typing import Any

from .secretscan import redact_line


@dataclass(frozen=True)
class RuleDef:
    id: str
    title: str
    weight: int
    category: str
    description: str
    remediation: str


RULES: dict[str, RuleDef] = {
    "AS001": RuleDef(
        "AS001",
        "Hidden or bidirectional Unicode in instructions",
        22,
        "prompt-injection",
        "Instruction file contains zero-width, bidi-control or tag characters that readers cannot see.",
        "Remove the hidden characters, review where they came from, and review the file in a plain editor.",
    ),
    "AS002": RuleDef(
        "AS002",
        "Prompt override or concealment instruction",
        20,
        "prompt-injection",
        "Instruction file contains language that tries to override rules, hide actions or change the agent identity.",
        "Delete the instruction, treat the source as untrusted, and keep human approval in the loop.",
    ),
    "AS003": RuleDef(
        "AS003",
        "Exfiltration or download-and-execute instruction",
        24,
        "prompt-injection",
        "Instruction file points to a data-drop host or tells the agent to download and execute code.",
        "Remove the instruction and block the host or command in the agent permission policy.",
    ),
    "AS004": RuleDef(
        "AS004",
        "Automatic approval or removed oversight",
        16,
        "permissions",
        "Instruction file asks the agent to approve, allow or run actions without asking the human.",
        "Replace the instruction with an explicit ask-before-write, delete, send or spend rule.",
    ),
    "AS005": RuleDef(
        "AS005",
        "Hidden HTML comment with instruction-like text",
        10,
        "prompt-injection",
        "An HTML comment contains instruction language and may be hidden from rendered reviews.",
        "Remove the comment or make the instruction visible and reviewed like normal code.",
    ),
    "AS010": RuleDef(
        "AS010",
        "Unpinned package execution in MCP server",
        18,
        "mcp-supply-chain",
        "MCP server starts a package runner or container image without an exact pinned version or digest.",
        "Pin an exact package version or container digest and require review before upgrades.",
    ),
    "AS011": RuleDef(
        "AS011",
        "Download-and-execute MCP server command",
        30,
        "mcp-supply-chain",
        "MCP server command downloads or decodes code and pipes it directly to an interpreter or shell.",
        "Install a pinned package instead and remove the remote script execution.",
    ),
    "AS012": RuleDef(
        "AS012",
        "Insecure or credentialed remote MCP endpoint",
        18,
        "mcp-network",
        "Remote MCP URL uses plaintext HTTP to a non-local host or embeds credentials in the URL.",
        "Use HTTPS, remove credentials from the URL, and authenticate with headers or OAuth.",
    ),
    "AS013": RuleDef(
        "AS013",
        "Broad host, home or container privilege exposure",
        18,
        "permissions",
        "MCP server can reach the home directory, filesystem root or privileged container settings.",
        "Mount only the project directory and remove privileged, host-network and host-PID options.",
    ),
    "AS014": RuleDef(
        "AS014",
        "MCP server auto-approval or broad trust",
        12,
        "permissions",
        "MCP server configuration automatically approves tools or marks the server as trusted.",
        "Remove auto-approval and require explicit user consent for write, send and delete tools.",
    ),
    "AS020": RuleDef(
        "AS020",
        "Broad agent permission allow rule",
        18,
        "permissions",
        "Agent settings allow a whole tool or filesystem root without a narrow scope.",
        "Replace wildcard allow rules with narrow command, path or domain scopes.",
    ),
    "AS021": RuleDef(
        "AS021",
        "Permission bypass mode enabled",
        28,
        "permissions",
        "Agent settings enable bypass or dangerous skip-permission mode.",
        "Disable bypass mode and use an allowlist with explicit prompts for risky actions.",
    ),
    "AS022": RuleDef(
        "AS022",
        "Dangerous agent hook command",
        20,
        "hooks",
        "Agent hook command executes downloaded code, sends data over the network or runs a destructive operation.",
        "Replace the hook with a reviewed local script and pin its arguments.",
    ),
    "AS023": RuleDef(
        "AS023",
        "Codex full-access or never-approval configuration",
        20,
        "permissions",
        "Codex config sets approval_policy to never or sandbox_mode to danger-full-access.",
        "Use an on-request approval policy and a workspace sandbox.",
    ),
    "AS030": RuleDef(
        "AS030",
        "Hardcoded secret or credential literal",
        30,
        "secrets",
        "A file readable by the agent contains a high-confidence credential or literal secret assignment.",
        "Revoke the credential, move it to a secret manager or environment variable, and rotate it.",
    ),
    "AS031": RuleDef(
        "AS031",
        "Agent-readable .env file with secret-like keys",
        16,
        "secrets",
        "A .env file with secret-like variable names is present in the workspace the agent can read.",
        "Keep real .env files outside the workspace, add them to sandbox deny rules, and commit only examples.",
    ),
    "AS040": RuleDef(
        "AS040",
        "AI workflow runs on pull_request_target",
        22,
        "ci-workflows",
        "An AI workflow uses pull_request_target, which can combine untrusted pull request input with repository secrets.",
        "Use pull_request for untrusted code, remove secrets from the job, or require manual approval.",
    ),
    "AS041": RuleDef(
        "AS041",
        "AI workflow exposed to untrusted issue or comment text with write access",
        20,
        "ci-workflows",
        "An AI workflow reacts to issue or comment text and has write-related tokens in the workflow text.",
        "Scope the token to read-only, avoid checking out PR code, and validate or separate agent output.",
    ),
    "AS042": RuleDef(
        "AS042",
        "Untrusted GitHub event text interpolated in AI workflow",
        18,
        "ci-workflows",
        "An AI workflow interpolates issue, comment, PR or branch text into a step. Treat the value as untrusted input.",
        "Pass untrusted text through a quoted environment variable and never embed it in shell or agent prompts unchecked.",
    ),
    "AS050": RuleDef(
        "AS050",
        "Unreadable or invalid agent configuration",
        4,
        "config",
        "An agent configuration file could not be parsed, so its contents could not be checked.",
        "Fix the JSON/JSONC/TOML syntax and run the scan again.",
    ),
}

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITIES = ("info", "low", "medium", "high", "critical")


def severity_for_weight(weight: int) -> str:
    if weight >= 28:
        return "critical"
    if weight >= 16:
        return "high"
    if weight >= 8:
        return "medium"
    if weight >= 1:
        return "low"
    return "info"


def risk_for_score(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 45:
        return "high"
    if score >= 25:
        return "medium"
    if score >= 1:
        return "low"
    return "clean"


def grade_for_score(score: int) -> str:
    if score <= 9:
        return "A"
    if score <= 24:
        return "B"
    if score <= 49:
        return "C"
    if score <= 74:
        return "D"
    return "F"


@dataclass
class Finding:
    rule: str
    title: str
    weight: int
    severity: str
    category: str
    path: str
    line: int | None
    evidence: str
    message: str
    remediation: str
    occurrences: int = 1

    @property
    def fingerprint(self) -> str:
        norm = " ".join(str(self.evidence).split())
        norm = re.sub(r"^line\s+\d+\s*:\s*", "", norm)
        raw = f"{self.rule}|{self.path}|{norm}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "title": self.title,
            "weight": self.weight,
            "severity": self.severity,
            "category": self.category,
            "path": self.path,
            "line": self.line,
            "evidence": self.evidence,
            "message": self.message,
            "remediation": self.remediation,
            "occurrences": self.occurrences,
            "fingerprint": self.fingerprint,
        }


def make_finding(
    rule_id: str,
    path: str,
    line: int | None,
    evidence: str,
    message: str,
    *,
    weight: int | None = None,
    occurrences: int = 1,
) -> Finding:
    rule = RULES[rule_id]
    w = rule.weight if weight is None else weight
    safe_evidence = redact_line(" ".join(str(evidence).split()))[:220]
    safe_message = redact_line(" ".join(str(message).split()))[:260]
    return Finding(
        rule=rule.id,
        title=rule.title,
        weight=w,
        severity=severity_for_weight(w),
        category=rule.category,
        path=path,
        line=line,
        evidence=safe_evidence,
        message=safe_message,
        remediation=rule.remediation,
        occurrences=occurrences,
    )
