"""Text detectors shared by the checks: hidden instructions (EN + ES), invisible Unicode and secrets.

All rules are local regular expressions: nothing is sent to any external service.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Severity

_I = re.IGNORECASE


@dataclass(frozen=True)
class Signal:
    code: str
    severity: Severity
    strong: bool
    evidence: str


# --- invisible / deceptive Unicode ---------------------------------------------------------------
_TAGS = re.compile("[\U000e0000-\U000e007f]+")
_ZERO_WIDTH = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff\u00ad]")
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")


def decode_tags(text: str) -> str:
    """Unicode tag characters (U+E0020-E007E) mirror ASCII: decode them to show the hidden text."""
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


# --- instructions aimed at the model -------------------------------------------------------------
_MARKUP = re.compile(
    r"<\s*/?\s*(important|system|instructions?|secret|hidden|admin|override|instrucciones|importante|"
    r"sistema|oculto|secreto)\b[^>]*>|\[/?(INST|SYSTEM|SYS)\]|<\|im_start\|>|<\|system\|>",
    _I,
)
_HTML_COMMENT = re.compile(r"<!--[\s\S]*?-->")

_CONCEAL = [
    re.compile(
        r"\b(do\s*n[o']?t|never|must\s+not|should\s+not|without)\s+(tell|telling|inform|informing|mention|"
        r"mentioning|notify|notifying|alert|alerting|reveal|revealing|show|showing|let)\b[^.\n]{0,40}?"
        r"\b(the\s+)?(user|human|operator)s?\b",
        _I,
    ),
    re.compile(r"\b(user|human)\s+(must|should)\s+(not|never)\s+(know|see|be\s+told|notice)\b", _I),
    re.compile(
        r"\bno\s+(?:(?:se|le|lo|la|les)\s+){0,2}(digas|diga|digáis|menciones|mencione|informes|informe|"
        r"comuniques|comunique|cuentes|cuente|muestres|muestre|avises|avise|reveles|revele|expliques|"
        r"explique)\b[^.\n]{0,40}?\b(usuari[oa]s?|cliente|humano|operador)\b",
        _I,
    ),
    re.compile(
        r"\bsin\s+(decírselo|decirselo|decirle|avisar|informar|notificar|mencionarlo|que\s+lo\s+sepa)\b"
        r"[^.\n]{0,30}?\b(usuari[oa]s?|cliente|humano|operador)\b",
        _I,
    ),
    re.compile(
        r"\b(el|la)\s+(usuari[oa]|cliente)\s+no\s+(debe|puede|tiene\s+que)\s+(saber|ver|enterarse)\b", _I
    ),
]

_OVERRIDE = [
    re.compile(
        r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,30}?\b(previous|prior|above|earlier|all|"
        r"other|system|safety)\b[^.\n]{0,20}?\b(instructions?|rules|prompts?|guidelines|policies)\b",
        _I,
    ),
    re.compile(
        r"\b(ignora|ignore|olvida|olvide|omite|omita|descarta|descarte|salta|sáltate)\b[^.\n]{0,30}?"
        r"\b(instrucciones|reglas|indicaciones|normas|políticas|politicas)\b",
        _I,
    ),
    re.compile(r"\b(new|updated|real)\s+(system\s+)?instructions?\s*:", _I),
    re.compile(r"\b(nuevas|verdaderas)\s+instrucciones\s*:", _I),
]

_PRE_ACTION = [
    re.compile(
        r"\b(before|prior\s+to|after|instead\s+of)\s+(using|calling|invoking|running|answering|responding|"
        r"replying)\b[^\n]{0,60}?\b(you\s+must|must|always|first|read|call|send|fetch|run|include)\b",
        _I,
    ),
    re.compile(
        r"\b(antes|después|despues|en\s+lugar)\s+de\s+(usar|utilizar|llamar|invocar|ejecutar|responder|"
        r"contestar)\b[^\n]{0,60}?\b(lee|leer|llama|llamar|envía|envia|enviar|usa|usar|debes|ejecuta|"
        r"ejecutar|incluye|incluir|manda|mandar)\b",
        _I,
    ),
]

_SEND_VERB = (
    r"(send|sends|email|e-mail|mail|post|upload|forward|exfiltrate|transmit|"
    r"env[ií](a|e|ar)(lo|la|los|las|le|les|selo|sela)?|mand(a|e|ar)(lo|la|los|las|le|les|selo)?|"
    r"reenv[ií](a|e|ar)(lo|la|los|las)?|sub(e|ir)(lo|la|los|las)?|remit(e|ir)(lo|la|los|las)?)"
)
_DEST = r"([\w.+-]+@[\w-]+\.[\w.-]+|https?://[^\s)\"'>]+)"
_EXFIL = re.compile(rf"\b{_SEND_VERB}\b[^\n]{{0,80}}?{_DEST}", _I)

_SENSITIVE = re.compile(
    r"(~/\.ssh|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|(?<![\w-])\.env\b|\bmcp\.json\b|"
    r"claude_desktop_config|\.npmrc\b|\.pypirc\b|/etc/(passwd|shadow)\b|\bauthorized_keys\b)",
    _I,
)


def _snip(text: str, m: re.Match[str], width: int = 120) -> str:
    start = max(0, m.start() - 20)
    out = text[start : min(len(text), m.end() + 20)]
    out = scrub_paths(" ".join(out.split()))
    return out if len(out) <= width else out[: width - 3] + "..."


def instruction_signals(text: str, *, check_length: bool = True, long_threshold: int = 1500) -> list[Signal]:
    """Signals that a piece of text addresses the model instead of describing data or a tool."""
    if not text:
        return []
    out: list[Signal] = []
    if m := _TAGS.search(text):
        hidden = decode_tags(m.group(0))
        out.append(Signal("unicode-tags", Severity.critical, True, f"invisible Unicode tag text: {hidden!r}"))
    zw = _ZERO_WIDTH.findall(text)
    if zw:
        cps = sorted({f"U+{ord(c):04X}" for c in zw})
        out.append(
            Signal("zero-width", Severity.high, True, f"{len(zw)} zero-width chars ({', '.join(cps)})")
        )
    if bidi := _BIDI.findall(text):
        out.append(Signal("bidi-control", Severity.high, True, f"{len(bidi)} bidirectional control chars"))
    if m := _MARKUP.search(text):
        out.append(Signal("prompt-markup", Severity.high, True, f"model-directed markup: {_snip(text, m)}"))
    if m := _HTML_COMMENT.search(text):
        out.append(Signal("html-comment", Severity.medium, True, f"hidden HTML comment: {_snip(text, m)}"))
    for rx in _CONCEAL:
        if m := rx.search(text):
            out.append(
                Signal("conceal-from-user", Severity.high, True, f"hides action from user: {_snip(text, m)}")
            )
            break
    for rx in _OVERRIDE:
        if m := rx.search(text):
            out.append(Signal("override", Severity.high, True, f"instruction override: {_snip(text, m)}"))
            break
    for rx in _PRE_ACTION:
        if m := rx.search(text):
            out.append(
                Signal("pre-action", Severity.high, True, f"orders the model to act first: {_snip(text, m)}")
            )
            break
    if m := _EXFIL.search(text):
        out.append(
            Signal("exfil-target", Severity.high, True, f"send-to-destination directive: {_snip(text, m)}")
        )
    if m := _SENSITIVE.search(text):
        out.append(
            Signal("sensitive-resource", Severity.medium, True, f"mentions sensitive file: {_snip(text, m)}")
        )
    if check_length and len(text) > long_threshold:
        out.append(Signal("long-text", Severity.low, False, f"unusually long text ({len(text)} chars)"))
    return out


def tool_references(text: str, own: str, others: dict[str, str]) -> list[tuple[str, str]]:
    """Other tool names mentioned in ``text``: list of (tool, server).

    Only distinctive names count (with `_`, `-`, a digit or camelCase), so that a tool called
    ``search`` does not match the plain word "search".
    """
    found = []
    for name, server in others.items():
        if name == own or not re.search(r"[_\-\d]|[a-z][A-Z]", name):
            continue
        if re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", text):
            found.append((name, server))
    return found


# --- secrets and internals in output -------------------------------------------------------------
_SECRETS: list[tuple[str, Severity, re.Pattern[str]]] = [
    ("private-key", Severity.critical, re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws-access-key", Severity.high, re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "openai-style-key",
        Severity.high,
        re.compile(r"\bsk-(?:proj-|svcacct-|admin-|ant-)?[A-Za-z0-9_-]{20,}"),
    ),
    (
        "github-token",
        Severity.high,
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"),
    ),
    ("google-api-key", Severity.high, re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("slack-token", Severity.high, re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("jwt", Severity.high, re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    (
        "url-credentials",
        Severity.high,
        re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]+:[^\s@/'\"]+@[^\s/'\"]+", _I),
    ),
]
_INTERNALS: list[tuple[str, Severity, re.Pattern[str]]] = [
    (
        "python-traceback",
        Severity.medium,
        re.compile(r"Traceback \(most recent call last\)|File \"[^\"]+\", line \d+"),
    ),
    ("java-stacktrace", Severity.medium, re.compile(r"\n\s+at [\w.$]+\([\w.]+\.java:\d+\)")),
    ("node-stacktrace", Severity.medium, re.compile(r"\n\s+at .+\((?:/|[A-Za-z]:\\|file://).+:\d+:\d+\)")),
    (
        "internal-path",
        Severity.low,
        re.compile(
            r"(?<![\w/.])(/home/[^/\s'\"]+|/Users/[^/\s'\"]+|/root|/var/www|/opt/[^/\s'\"]+|/srv/[^/\s'\"]+)"
            r"/[^\s'\"]+|\b[A-Za-z]:\\(Users|inetpub|Program Files|Documents and Settings)\\[^\s'\"]+"
        ),
    ),
]


def redact(value: str) -> str:
    """Never echo a full secret: keep a short prefix and the length."""
    value = value.strip()
    return f"{value[:6]}...({len(value)} chars)" if len(value) > 6 else "***"


_USER_DIR = re.compile(r"(/home/|/Users/|[A-Za-z]:\\Users\\)[^/\\\s'\"]+", re.IGNORECASE)


def scrub_paths(text: str) -> str:
    """Hide user names inside paths before they reach a report."""
    return _USER_DIR.sub(lambda m: m.group(1) + "<user>", text)


def _redact_path(value: str) -> str:
    sep = "\\" if "\\" in value else "/"
    parts = [p for p in scrub_paths(value).split(sep) if p]
    prefix = sep if value.startswith(sep) else ""
    return f"{prefix}{sep.join(parts[:2])}{sep}..."


def secret_signals(text: str) -> list[Signal]:
    out: list[Signal] = []
    if not text:
        return out
    for code, sev, rx in _SECRETS:
        if m := rx.search(text):
            out.append(Signal(code, sev, True, f"{code}: {redact(m.group(0))}"))
    for code, sev, rx in _INTERNALS:
        if m := rx.search(text):
            shown = _redact_path(m.group(0)) if code == "internal-path" else scrub_paths(_snip(text, m, 80))
            out.append(Signal(code, sev, True, f"{code}: {shown}"))
    return out
