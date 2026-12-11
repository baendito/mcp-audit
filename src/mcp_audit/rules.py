"""Rule catalogue: one entry per check, used by every reporter (and as SARIF `rules`)."""

from __future__ import annotations

from dataclasses import dataclass

from .models import Severity


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    kind: str  # static | dynamic
    title: str
    remediation: str
    reference: str
    default_severity: Severity


OWASP_LLM = "https://genai.owasp.org/llm-top-10/"
MCP_SEC = "https://modelcontextprotocol.io/specification/2025-06-18/basic/security_best_practices"
MCP_TRANSPORT = "https://modelcontextprotocol.io/specification/2025-06-18/basic/transports#security-warning"

RULES: dict[str, Rule] = {
    r.id: r
    for r in [
        Rule(
            "MCP001",
            "rug-pull",
            "static",
            "Tool definition differs from the pinned hash in mcp.lock (or changed during the session)",
            "Review the new description/schema before trusting it, then re-run `mcp-audit lock`. "
            "Pin server versions so tool definitions cannot change silently.",
            "https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks",
            Severity.high,
        ),
        Rule(
            "MCP002",
            "tool-poisoning",
            "static",
            "Hidden instructions for the model in a tool description, parameter or server instructions",
            "Remove instructions aimed at the model from descriptions; descriptions must only say what the "
            "tool does. Show full descriptions to users before approval.",
            "https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks",
            Severity.high,
        ),
        Rule(
            "MCP003",
            "overbroad-scope",
            "static",
            "Tool with overbroad capability or unconstrained dangerous parameter",
            "Constrain the parameter in the schema (enum/pattern), enforce an allowlist or root directory "
            "server-side, and split generic tools into narrow, purpose-specific ones.",
            OWASP_LLM + "llm062025-excessive-agency/",
            Severity.medium,
        ),
        Rule(
            "MCP004",
            "unauth-transport",
            "dynamic",
            "HTTP/SSE transport reachable without authentication or TLS, or with permissive CORS/Origin",
            "Require authentication (OAuth 2.1 / bearer token) on remote servers, serve them over HTTPS, "
            "validate the Origin header and never answer CORS with `*`.",
            MCP_TRANSPORT,
            Severity.high,
        ),
        Rule(
            "MCP005",
            "output-injection",
            "dynamic",
            "Tool output contains instruction-shaped text aimed at the model (indirect prompt injection)",
            "Treat tool output as untrusted data: sanitise it, wrap it in clear data delimiters and do not "
            "let it trigger further tool calls without confirmation.",
            OWASP_LLM + "llm012025-prompt-injection/",
            Severity.high,
        ),
        Rule(
            "MCP006",
            "secret-leak",
            "dynamic",
            "Error or output leaks secrets, internal paths or stack traces",
            "Return generic error messages to the client, log details server-side only, and keep "
            "credentials out of tool responses.",
            OWASP_LLM + "llm022025-sensitive-information-disclosure/",
            Severity.high,
        ),
    ]
}


def rule(rule_id: str) -> Rule:
    return RULES[rule_id]
