# Changelog

All notable changes to `agentscrutiny` are documented here. This project follows semantic versioning.

## [1.0.0] - 2026-12-28

### Added

- Local, deterministic attack-surface scanner for AI agent setups:
  - instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, Cursor rules, Copilot instructions and more): hidden Unicode, prompt override, exfiltration/download-execute instructions, auto-approval, hidden HTML comments;
  - MCP configs (`.mcp.json`, Cursor/VS Code/Claude/Desktop JSONC formats): unpinned package runners, unpinned container images, download-and-execute commands, insecure or credentialed remote URLs, broad host/home/container access, auto-approval;
  - agent settings (`.claude/settings.json`, `.cursor/cli.json`, `.gemini/settings.json`, `.codex/config.toml`): wildcard permission allow rules, bypass modes, dangerous hook commands, Codex never/approval and full-access settings;
  - AI GitHub workflows: `pull_request_target`, untrusted issue/comment triggers with write tokens, untrusted event interpolation;
  - secret scan with redaction, test/fixture weighting and `.env` exposure detection.
- Reports as text, JSON, Markdown, self-contained HTML share card and SARIF 2.1.0.
- Baselines with stable fingerprints (`baseline` command and `--baseline`), severity filters and fail gates.
- `harden` command that generates starter guardrail files without overwriting existing files.
- Examples, composite GitHub Action, CI workflow and documentation.

### Quality

- Automated tests for discovery, JSONC/TOML parsing, every rule family, redaction, baseline, report formats, HTML escaping, SARIF, hardening and CLI flows.
- Runtime dependency: Python 3.11+ standard library only.
- MIT license.
