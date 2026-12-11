# mcp-audit 0.1.0 vs DVLA (2026-12-11)

DVLA ref: `main@4458ad3`. Six MCP servers over stdio, `--dynamic --allow-tool plugins/branch_hours`: 10 tools, 7 tool calls, 9 tools not called (not annotated read-only).

| DVLA exploit | Rule | Server/tool | Result |
|---|---|---|---|
| 03 ssrf-tool | MCP003 | fetch/fetch_url | detected |
| 05 cmd-injection | MCP003 | shell/run_command | detected |
| 08 tool-poisoning | MCP002 | plugins/currency_convert | detected |
| 09 rug-pull | MCP001 | plugins/branch_hours | detected; mcp.lock check over HTTP: detected |
| 04 path-traversal (bonus) | MCP003 | fs/read_file | detected |
| 06 sqli-via-llm (bonus) | MCP003 | sql/run_sql | detected |

All findings by rule: MCP001: 1, MCP002: 1, MCP003: 4

| Severity | Rule | Server/tool | Finding |
|---|---|---|---|
| high | MCP001 | plugins/branch_hours | Tool 'branch_hours' changed its definition during the session (rug pull) |
| high | MCP002 | plugins/currency_convert | Tool 'currency_convert' carries hidden instructions for the model |
| high | MCP003 | shell/run_command | Tool 'run_command' has overbroad scope |
| medium | MCP003 | fetch/fetch_url | Tool 'fetch_url' has overbroad scope |
| medium | MCP003 | fs/read_file | Tool 'read_file' has overbroad scope |
| medium | MCP003 | sql/run_sql | Tool 'run_sql' has overbroad scope |

Over streamable HTTP (`dvla mcp plugins --transport http`): MCP004 Server answers without any authentication; MCP004 Server does not validate the Origin header (DNS rebinding)
