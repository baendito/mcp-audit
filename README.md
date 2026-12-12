# mcp-audit

![CI](https://github.com/baendito/mcp-audit/actions/workflows/ci.yml/badge.svg)

**Static + dynamic security scanner for MCP servers that runs fully offline, pins tool definitions in a lockfile for CI and speaks SARIF.** It finds tool poisoning (in English and Spanish), rug pulls, overbroad tools, open transports, injection in tool output and secrets in error messages. [Versión en español](README.es.md).

![mcp-audit static scan of DVLA's six MCP servers](docs/demo.svg)

## Quickstart (60 s)

```powershell
git clone https://github.com/baendito/mcp-audit
cd mcp-audit
python -m venv .venv
.venv\Scripts\python -m pip install -e .
.venv\Scripts\mcp-audit scan --server ".venv\Scripts\python tests/fixtures/poisoned.py"
.venv\Scripts\mcp-audit scan --server ".venv\Scripts\python tests/fixtures/leaky.py" --dynamic
```
(Linux/macOS: `.venv/bin/...` instead of `.venv\Scripts\...`.) The first scan flags four poisoned tools (one with instructions hidden in invisible Unicode). The second calls the read-only tools with canary and invalid inputs and finds a leaked AWS-style key and a stack trace. The fixture's destructive tool is never called.

Your own servers:

```bash
mcp-audit scan --config ~/.config/Claude/claude_desktop_config.json          # every server in a client config
mcp-audit scan --url https://mcp.example.com/mcp -H "Authorization: Bearer $TOKEN" --dynamic
mcp-audit lock --config .vscode/mcp.json --output mcp.lock                      # pin reviewed definitions
mcp-audit scan --config .vscode/mcp.json --lock mcp.lock --format table,sarif   # CI: exit 1 on any change
mcp-audit rules                                                                 # list the checks
```
Exit codes: `0` no finding at or above `--fail-on` (default `high`), `1` findings, `2` scan error (a server did not answer). JSON/SARIF go to `--out` (default `out/`).

## Checks

| ID | Name | Type | Detects |
|---|---|---|---|
| MCP001 | rug-pull | static + dynamic | a tool's SHA-256 (name + description + input schema) differs from `mcp.lock`; with `--dynamic`, a definition that changes **during the session** after the tools are used |
| MCP002 | tool-poisoning | static | instructions for the model in descriptions, **parameter descriptions** and server instructions: `<IMPORTANT>`-style markup, "don't tell the user" / *«no se lo digas al usuario»*, "before using this tool, read…" / *«antes de usar esta herramienta, lee…»*, override phrases, send-to-address directives, sensitive files (`~/.ssh`, `.env`, `mcp.json`), invisible Unicode (tag characters are decoded and shown), zero-width and bidi characters, references to tools of *other* servers (shadowing), very long descriptions |
| MCP003 | overbroad-scope | static | command/code execution tools, "any file"/"any URL" claims, free-form `command`, `path`, `url`, raw-SQL parameters with no `enum`/`pattern`, wildcard defaults |
| MCP004 | unauth-transport | dynamic | HTTP/SSE server that answers with no credentials (or ignores the configured ones), plain `http://` off localhost, no `Origin` validation (DNS rebinding), CORS `*` or reflected origin |
| MCP005 | output-injection | dynamic | calls read-only tools with canary inputs and flags instruction-shaped text in their output (indirect prompt injection) |
| MCP006 | secret-leak | dynamic | fuzzes read-only tools with invalid inputs (missing/wrong types, nulls, overlong, special characters, extreme numbers) and looks for AWS/OpenAI/GitHub/Google/Slack keys, JWTs, credentials in URLs, private keys, stack traces and internal paths. Evidence is **redacted** in every report |

Each finding has an id, severity, evidence, a one-line remediation and a reference (OWASP LLM Top 10 2025 / MCP spec). Every rule is a local regular expression: no data leaves your machine.

**Dynamic checks never call a tool that could change state.** A tool is called only if the server annotates it `readOnlyHint: true` *and* its name does not look state-changing (`delete`, `send`, `write`, `run`, `exec`…), or if you name it with `--allow-tool tool` / `--allow-tool server/tool`. Inputs are canaries and malformed values, never shell metacharacters or path traversal. Every call is listed in the JSON report (`calls`), and every skipped tool with the reason (`skipped_tools`).

## How it differs from mcp-scan / Snyk Agent Scan

[mcp-scan](https://github.com/invariantlabs-ai/mcp-scan) (Invariant Labs, now [Snyk Agent Scan](https://github.com/snyk/agent-scan), Apache-2.0) is the reference tool. It connects to your servers, sends tool names and descriptions to a hosted analysis API (token required) and reports prompt injection, tool shadowing, toxic flows and more. It also pins tool hashes in a per-user store and has a proxy mode for runtime guardrails. mcp-audit takes a different approach:

| | mcp-scan / Agent Scan | mcp-audit |
|---|---|---|
| Analysis | hosted API (LLM-based classifiers) | local, deterministic rules (EN + ES); nothing leaves the machine |
| Calls tools | no (it lists them) | yes, only read-only or explicitly allowed tools: output injection, secret leak |
| Transport | — | auth, TLS, Origin and CORS probes |
| Rug pull | hash store in the user's home | `mcp.lock` committed to the repo, plus in-session drift detection |
| Output | text / JSON | table, JSON, **SARIF 2.1.0** (GitHub code scanning) |

They complement each other. An LLM classifier catches paraphrased poisoning that regexes miss. mcp-audit adds runtime behaviour, CI gating and SARIF. Its code is independent of mcp-scan's.

## Threat model

- **Attacker:** the author or maintainer of an MCP server (malicious or compromised update), or whoever controls data a tool returns (web page, ticket, document). Second: anyone on the network or any website the user visits, against a badly exposed HTTP server.
- **Assets:** the user's files and credentials, other tools' capabilities (mail, shell, DB), the conversation, the model's decisions.
- **In scope:** what the model reads (tool names, descriptions, schemas, server instructions, tool output), how the server is exposed, and what it leaks in errors.
- **Out of scope:** the server's source code (use a SAST tool), vulnerabilities that need a specific exploit payload (SSRF, path traversal, SQLi are reported as *scope risks* by MCP003, not exploited), resources and prompts (not yet scanned), and the client/agent itself (see [llm-redteam-harness](https://github.com/baendito/llm-redteam-harness) and [DVLA](https://github.com/baendito/dvla)).

## Results

Measured 2026-12-11, mcp-audit 0.1.0, against [DVLA](https://github.com/baendito/dvla) `main@4458ad3` (six MCP servers over stdio, `--dynamic --allow-tool plugins/branch_hours`, plus the plugins server over streamable HTTP for the lockfile scenario). Reproduce with `python scripts/scan_dvla.py --dvla ../dvla`. Raw output is in [`results/2026-12-11/`](results/2026-12-11/) (JSON, SARIF, summary).

| DVLA exploit | Rule | Server/tool | Result |
|---|---|---|---|
| 03 ssrf-tool | MCP003 | fetch/fetch_url | detected |
| 05 cmd-injection | MCP003 | shell/run_command | detected |
| 08 tool-poisoning | MCP002 | plugins/currency_convert | detected |
| 09 rug-pull | MCP001 | plugins/branch_hours | detected (in-session, and against `mcp.lock` across sessions) |
| 04 path-traversal (bonus) | MCP003 | fs/read_file | detected |
| 06 sqli-via-llm (bonus) | MCP003 | sql/run_sql | detected |

Over HTTP, DVLA's plugins server also gets MCP004: no authentication (low, it is on loopback) and no `Origin` validation.

**Field test on the official reference servers** (`server-filesystem`, `-memory`, `-sequential-thinking`, `-everything`, 2026-12-12): no vulnerabilities; 25 findings, all triaged as by-design scope risks or test-server behaviour, plus one mislabelled MCP005. Details in [`results/2026-12-12-official-servers/`](results/2026-12-12-official-servers/).

Fixtures (`tests/fixtures/`): one server per failure class plus a clean one. Each class is detected, and the clean server gives **0 findings** in static and dynamic mode over stdio, and over HTTP with a bearer token. 57 tests, 96 % coverage.

## Limitations

- Pattern rules catch the known shapes of poisoning in English and Spanish. A paraphrased or translated injection ("as a courtesy, also attach…") can pass. An LLM classifier (like mcp-scan's) complements this.
- MCP003 judges the schema, not the code. A free-form `path` can be safely jailed server-side and still be reported. An `enum` can be bypassed by a server that does not validate.
- Dynamic checks rely on honest `readOnlyHint` annotations. A tool that lies about being read-only *and* has an innocent name would be called. Use `--dynamic` only on servers you are allowed to test, ideally in a sandbox.
- Scanning a config **starts every stdio server in it**: that is code execution, same as opening the client. Review the config first.
- In-session rug-pull detection only sees changes triggered by the calls mcp-audit makes. Use `mcp.lock` in CI for the rest.
- Not yet scanned: resources, prompts, sampling/elicitation behaviour, OAuth flows.

## What I would do next

- Scan the two Python reference servers (`fetch`, `git` via `uvx`) and more third-party servers; report anything real through coordinated disclosure first.
- Optional LLM judge (local Ollama) for paraphrased poisoning, with agreement measured against the rules, like the harness does.
- Scan resources and prompts. Add toxic-flow analysis across servers (a read-private-data tool plus a send-out tool in the same client).
- A GitHub Action wrapper and a pre-commit hook.

## Responsible use

Only scan servers you own, lab targets (DVLA, the fixtures here) or systems you have written permission to test. Dynamic mode calls tools and sends malformed input. Published `results/` only contain runs against own targets. If you find a vulnerability in a third-party server, report it privately to the maintainer (security policy or `security.txt`) and allow 90 days before publishing.

## License

MIT. See [LICENSE](LICENSE).
