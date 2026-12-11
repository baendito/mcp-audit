# Field test: official MCP reference servers (2026-12-12)

mcp-audit 0.1.0, `--dynamic` (read-only tools only; 134 calls, 24 write tools not called), Windows, Node via `npx`, stdio, filesystem rooted in an empty sandbox folder. Raw JSON is not published: it holds local paths of the scanning machine.

| Server (npm `@modelcontextprotocol/…`) | serverInfo | Tools | Findings |
|---|---|---|---|
| `server-filesystem` | secure-filesystem-server 2.4.3 | 16 | 9 × low MCP006, 13 × medium MCP003 |
| `server-memory` | memory-server 2.2.3 | 9 | none |
| `server-sequential-thinking` | sequential-thinking-server 2.2.1 | 1 | none |
| `server-everything` | mcp-servers/everything 2.4.1 | 23 | 2 × medium MCP003, 1 × medium MCP005 |

## Triage

No vulnerability was found, so there is nothing to disclose. What the findings mean:

- **MCP003 on filesystem (13, medium)**: every path parameter is free-form in the schema. The server enforces its allowed roots in code, which mcp-audit does not read (documented limitation: MCP003 judges the schema, not the implementation). Correct as a *scope risk*, not a bug.
- **MCP006 on filesystem (9, low)**: responses and error messages contain absolute paths inside the allowed root. Expected for a filesystem tool; worth knowing if paths themselves are sensitive.
- **MCP003 on everything (2, medium)**: free-form `uri`/`url` on demo tools.
- **MCP005 on everything/get-env (1, medium)**: `everything` is a test server that returns the environment on purpose; the output names a credentials file (`.npmrc`). The finding is right that the output is sensitive, but its title ("instructions aimed at the model") overstates it: a precision issue in mcp-audit, tracked below.
- **memory, sequential-thinking**: 0 findings.

## What this taught the tool

- MCP005 should report *sensitive data in output* separately from *model-directed instructions* (planned split into two rules).
- Real servers look noisier than DVLA on MCP003: use `--fail-on high` in CI and treat MCP003 as review items.
