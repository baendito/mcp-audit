"""Data model: scan targets, tool snapshots and findings."""

from __future__ import annotations

import hashlib
import json
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


class Severity(StrEnum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)

    def at_least(self, other: Severity) -> bool:
        return self.rank >= other.rank


class Target(BaseModel):
    """One MCP server to scan: a local command (stdio) or a remote endpoint (http / sse)."""

    name: str
    transport: Literal["stdio", "http", "sse"]
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    cwd: str | None = None
    url: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    source: str | None = None  # config file the target was read from (SARIF location)
    source_line: int | None = None

    def describe(self) -> str:
        if self.transport == "stdio":
            return " ".join([self.command or "", *self.args]).strip()
        return f"{self.url} ({self.transport})"


class ToolInfo(BaseModel):
    name: str
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    annotations: dict[str, Any] = Field(default_factory=dict)

    def fingerprint(self) -> str:
        """SHA-256 of what the model sees: name + description + input schema (canonical JSON)."""
        blob = json.dumps(
            {"name": self.name, "description": self.description, "inputSchema": self.input_schema},
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    @property
    def read_only(self) -> bool:
        return self.annotations.get("readOnlyHint") is True


class ServerSnapshot(BaseModel):
    name: str
    server_name: str | None = None
    server_version: str | None = None
    instructions: str | None = None
    tools: list[ToolInfo] = Field(default_factory=list)


class Finding(BaseModel):
    rule_id: str
    severity: Severity
    server: str
    tool: str | None = None
    message: str
    evidence: list[str] = Field(default_factory=list)
    remediation: str = ""
    reference: str = ""
    location: str | None = None  # config file
    line: int | None = None

    def key(self) -> str:
        return f"{self.rule_id}|{self.server}|{self.tool or ''}|{self.message}"


class ScanError(BaseModel):
    server: str
    error: str


class CallRecord(BaseModel):
    """A tool call made by a dynamic check (kept in the JSON report for transparency)."""

    server: str
    tool: str
    check: str
    arguments: dict[str, Any]
    is_error: bool = False
    output_chars: int = 0


class Report(BaseModel):
    tool: str = "mcp-audit"
    version: str
    generated_at: str
    dynamic: bool = False
    targets: list[dict[str, Any]] = Field(default_factory=list)
    servers: list[ServerSnapshot] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    errors: list[ScanError] = Field(default_factory=list)
    calls: list[CallRecord] = Field(default_factory=list)
    skipped_tools: list[str] = Field(default_factory=list)

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)
