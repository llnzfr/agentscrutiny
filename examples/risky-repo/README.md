# intentionally risky example repository

This folder is a demo fixture for `agentscrutiny`. It contains prompt-injection text, hidden Unicode, an unpinned MCP server, broad permissions, a dangerous hook, an exposed `.env` file and a hardcoded secret.

Do not copy these settings into a real project. Scan it with:

```bash
agentscrutiny scan examples/risky-repo
```
