"""Audit proxy PAC files offline with a small JavaScript token scanner."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low")
PROXY_MARKERS = frozenset({"PROXY", "HTTP", "HTTPS", "SOCKS", "SOCKS4", "SOCKS5"})
PAC_MARKERS = PROXY_MARKERS | {"DIRECT"}
SUSPICIOUS_CALLS = frozenset(
    {
        "eval",
        "Function",
        "setTimeout",
        "setInterval",
        "importScripts",
        "XMLHttpRequest",
        "ActiveXObject",
        "WebSocket",
        "fetch",
        "atob",
        "btoa",
        "unescape",
        "decodeURIComponent",
    }
)
SUSPICIOUS_OBJECTS = frozenset({"localStorage", "sessionStorage", "indexedDB"})
DOCUMENT_MEMBERS = frozenset({"write", "writeln", "cookie"})
WINDOW_MEMBERS = frozenset({"location", "open", "eval"})
IDENT_START = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$")
IDENT_CHARS = IDENT_START | frozenset("0123456789")
ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
UNMARKED_MESSAGE = "does not start with a PAC marker (PROXY, SOCKS, HTTPS or DIRECT)"


class AuditError(ValueError):
    """The input cannot be read as a PAC text file."""


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    line: int
    dynamic: bool = False


@dataclass(frozen=True)
class ReturnInfo:
    line: int
    value: str | None


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    source: str
    line: int
    message: str

    def location(self) -> str:
        return f"{self.source}:{self.line}"

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "severity": self.severity,
            "source": self.source,
            "line": self.line,
            "message": self.message,
        }


def _read_string(text: str, index: int, line: int) -> tuple[Token, int, int]:
    quote = text[index]
    start_line = line
    index += 1
    buffer: list[str] = []
    dynamic = False
    length = len(text)
    while index < length:
        char = text[index]
        if char == quote:
            index += 1
            break
        if char == "\\" and index + 1 < length:
            following = text[index + 1]
            if following == "\n":
                line += 1
            else:
                buffer.append(ESCAPES.get(following, following))
            index += 2
            continue
        if char == "\n":
            line += 1
        if quote == "`" and char == "$" and index + 1 < length and text[index + 1] == "{":
            dynamic = True
        buffer.append(char)
        index += 1
    return Token("string", "".join(buffer), start_line, dynamic), index, line


def tokenize(text: str) -> list[Token]:
    """Split PAC source into identifiers, strings, numbers and punctuation."""
    tokens: list[Token] = []
    index = 0
    line = 1
    length = len(text)
    while index < length:
        char = text[index]
        if char == "\n":
            line += 1
            index += 1
            continue
        if char.isspace():
            index += 1
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "/":
            index += 2
            while index < length and text[index] != "\n":
                index += 1
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "*":
            index += 2
            while index + 1 < length and not (text[index] == "*" and text[index + 1] == "/"):
                if text[index] == "\n":
                    line += 1
                index += 1
            index = min(index + 2, length)
            continue
        if char in "'\"`":
            token, index, line = _read_string(text, index, line)
            tokens.append(token)
            continue
        if char in IDENT_START:
            start = index
            while index < length and text[index] in IDENT_CHARS:
                index += 1
            tokens.append(Token("ident", text[start:index], line))
            continue
        if char.isdigit():
            start = index
            while index < length and (text[index].isalnum() or text[index] in "._"):
                index += 1
            tokens.append(Token("number", text[start:index], line))
            continue
        tokens.append(Token("punct", char, line))
        index += 1
    return tokens


def _is_punct(token: Token | None, value: str) -> bool:
    return token is not None and token.kind == "punct" and token.value == value


def _function_body(tokens: Sequence[Token], start: int) -> list[Token]:
    open_index: int | None = None
    for index in range(start, len(tokens)):
        if _is_punct(tokens[index], "{"):
            open_index = index
            break
    if open_index is None:
        return []
    depth = 0
    for index in range(open_index, len(tokens)):
        if _is_punct(tokens[index], "{"):
            depth += 1
        elif _is_punct(tokens[index], "}"):
            depth -= 1
            if depth == 0:
                return list(tokens[open_index + 1 : index])
    return list(tokens[open_index + 1 :])


def _find_findproxy(tokens: Sequence[Token]) -> tuple[bool, list[Token], int]:
    for index in range(len(tokens) - 2):
        first = tokens[index]
        second = tokens[index + 1]
        third = tokens[index + 2]
        is_declaration = (
            first.kind == "ident"
            and first.value == "function"
            and second.kind == "ident"
            and second.value == "FindProxyForURL"
            and _is_punct(third, "(")
        )
        is_assignment = (
            first.kind == "ident"
            and first.value == "FindProxyForURL"
            and _is_punct(second, "=")
            and third.kind == "ident"
            and third.value == "function"
        )
        if is_declaration or is_assignment:
            return True, _function_body(tokens, index), first.line
    return False, [], 1


def _returns(scope: Sequence[Token]) -> list[ReturnInfo]:
    results: list[ReturnInfo] = []
    for index, token in enumerate(scope):
        if token.kind != "ident" or token.value != "return":
            continue
        following: list[Token | None] = list(scope[index + 1 : index + 4])
        following += [None] * (3 - len(following))
        nxt, after, third = following
        if nxt is None or (nxt.kind == "punct" and nxt.value in (";", "}")):
            results.append(ReturnInfo(token.line, None))
        elif nxt.kind == "string" and not nxt.dynamic and not _is_punct(after, "+"):
            results.append(ReturnInfo(token.line, nxt.value))
        elif (
            _is_punct(nxt, "(")
            and after is not None
            and after.kind == "string"
            and not after.dynamic
            and _is_punct(third, ")")
        ):
            results.append(ReturnInfo(token.line, after.value))
        else:
            results.append(ReturnInfo(token.line, None))
    return results


def _suspicious(tokens: Sequence[Token]) -> list[tuple[str, int]]:
    hits: list[tuple[str, int]] = []
    for index, token in enumerate(tokens):
        if token.kind != "ident":
            continue
        name = token.value
        previous = tokens[index - 1] if index > 0 else None
        following: list[Token | None] = list(tokens[index + 1 : index + 4])
        following += [None] * (3 - len(following))
        nxt, second, third = following
        if name in SUSPICIOUS_CALLS and _is_punct(nxt, "(") and not _is_punct(previous, "."):
            hits.append((name, token.line))
        elif (
            name == "String"
            and _is_punct(nxt, ".")
            and second is not None
            and second.kind == "ident"
            and second.value == "fromCharCode"
            and _is_punct(third, "(")
        ):
            hits.append(("String.fromCharCode", token.line))
        elif (
            name == "document"
            and _is_punct(nxt, ".")
            and second is not None
            and second.kind == "ident"
            and second.value in DOCUMENT_MEMBERS
        ):
            hits.append((f"document.{second.value}", token.line))
        elif (
            name == "window"
            and _is_punct(nxt, ".")
            and second is not None
            and second.kind == "ident"
            and second.value in WINDOW_MEMBERS
        ):
            hits.append((f"window.{second.value}", token.line))
        elif name in SUSPICIOUS_OBJECTS:
            hits.append((name, token.line))
    return hits


def audit_source(text: str, source: str) -> list[Finding]:
    """Run every PAC check on one source text."""
    tokens = tokenize(text)
    findings: list[Finding] = []

    def add(code: str, severity: str, line: int, message: str) -> None:
        findings.append(Finding(code, severity, source, line, message))

    found, body, function_line = _find_findproxy(tokens)
    if not found:
        add(
            "missing_findproxyforurl",
            "critical",
            1,
            "the file does not define a FindProxyForURL function",
        )
    else:
        returns = _returns(body)
        proxy_found = False
        for info in returns:
            if info.value is None:
                add(
                    "dynamic_return",
                    "medium",
                    info.line,
                    "return value is not a string literal; the PAC marker cannot be verified",
                )
                continue
            entries = [entry.strip() for entry in info.value.split(";") if entry.strip()]
            if not entries:
                add(
                    "unmarked_return",
                    "high",
                    info.line,
                    f"return entry {info.value!r} {UNMARKED_MESSAGE}",
                )
                continue
            direct_in_return = False
            for entry in entries:
                parts = entry.split()
                marker = parts[0].upper()
                if marker == "DIRECT":
                    direct_in_return = True
                elif marker in PROXY_MARKERS:
                    if len(parts) < 2:
                        add(
                            "invalid_proxy_entry",
                            "high",
                            info.line,
                            f"proxy entry {entry!r} has no host",
                        )
                    else:
                        proxy_found = True
                else:
                    add(
                        "unmarked_return",
                        "high",
                        info.line,
                        f"return entry {entry!r} {UNMARKED_MESSAGE}",
                    )
            if direct_in_return:
                add(
                    "direct_return",
                    "high",
                    info.line,
                    "the return value includes DIRECT; matching traffic bypasses the proxy",
                )
        if not returns:
            add(
                "no_proxy_return",
                "high",
                function_line,
                "FindProxyForURL has no return statement; no traffic is routed to a proxy",
            )
        elif not proxy_found and all(info.value is not None for info in returns):
            add(
                "no_proxy_return",
                "high",
                function_line,
                "no return statement routes traffic to a proxy with a PROXY, SOCKS or HTTPS marker",
            )
    for name, line in _suspicious(tokens):
        add(
            "suspicious_function",
            "high",
            line,
            f"suspicious function or API {name!r} is used in a PAC file",
        )
    return findings


def audit_file(path: str) -> list[Finding]:
    """Read a PAC file and audit it."""
    name = Path(path).name
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AuditError(f"cannot read {path}: {exc}") from exc
    return audit_source(text, name)
