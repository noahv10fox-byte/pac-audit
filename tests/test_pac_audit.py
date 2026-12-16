"""Tests for pac-audit tokenizer, checks and CLI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from pac_audit import __version__
from pac_audit.cli import main
from pac_audit.core import AuditError, audit_file, audit_source, tokenize


def codes(findings: list) -> list[str]:
    return [finding.code for finding in findings]


def test_clean_pac_has_no_findings() -> None:
    text = (
        "function FindProxyForURL(url, host) {\n"
        "    if (isPlainHostName(host)) {\n"
        '        return "PROXY proxy.corp.example:8080";\n'
        "    }\n"
        '    return "PROXY proxy.corp.example:8080";\n'
        "}\n"
    )
    assert audit_source(text, "clean.pac") == []
    assigned = (
        "var FindProxyForURL = function(url, host) {\n"
        '    return "PROXY p1:8080; SOCKS s1:1080; HTTPS h1:443";\n'
        "};\n"
    )
    assert audit_source(assigned, "clean.js") == []


def test_direct_return_and_unmarked_entries() -> None:
    text = (
        "function FindProxyForURL(url, host) {\n"
        '    if (host == "intranet") return "DIRECT";\n'
        '    if (dnsDomainIs(host, ".corp.example")) {\n'
        '        return "PROXY proxy.corp.example:8080; DIRECT";\n'
        "    }\n"
        '    return "proxy-backup.corp.example:3128";\n'
        "}\n"
    )
    findings = audit_source(text, "corp.pac")
    assert [(f.code, f.severity, f.line) for f in findings] == [
        ("direct_return", "high", 2),
        ("direct_return", "high", 4),
        ("unmarked_return", "high", 6),
    ]
    assert findings[0].location() == "corp.pac:2"
    assert findings[0].message == (
        "the return value includes DIRECT; matching traffic bypasses the proxy"
    )
    assert findings[2].message == (
        "return entry 'proxy-backup.corp.example:3128' does not start with a PAC marker "
        "(PROXY, SOCKS, HTTPS or DIRECT)"
    )
    assert findings[0].to_dict() == {
        "code": "direct_return",
        "severity": "high",
        "source": "corp.pac",
        "line": 2,
        "message": findings[0].message,
    }


def test_missing_findproxyforurl() -> None:
    text = (
        "// old entry name\n"
        "function FindProxyForURLEx(url, host) {\n"
        '    eval("x");\n'
        '    return "DIRECT";\n'
        "}\n"
    )
    findings = audit_source(text, "broken.pac")
    assert [(f.code, f.severity, f.line) for f in findings] == [
        ("missing_findproxyforurl", "critical", 1),
        ("suspicious_function", "high", 3),
    ]
    assert findings[0].message == "the file does not define a FindProxyForURL function"
    assert findings[1].message == "suspicious function or API 'eval' is used in a PAC file"


def test_no_proxy_return_and_invalid_entries() -> None:
    only_direct = 'function FindProxyForURL(url, host) { return "DIRECT"; }'
    findings = audit_source(only_direct, "direct.pac")
    assert [(f.code, f.severity, f.line) for f in findings] == [
        ("direct_return", "high", 1),
        ("no_proxy_return", "high", 1),
    ]
    no_return = "function FindProxyForURL(url, host) { }"
    findings = audit_source(no_return, "empty.pac")
    assert [(f.code, f.severity, f.line) for f in findings] == [("no_proxy_return", "high", 1)]
    invalid = 'function FindProxyForURL(url, host) { return "PROXY"; }'
    findings = audit_source(invalid, "bad.pac")
    assert [(f.code, f.message) for f in findings] == [
        ("invalid_proxy_entry", "proxy entry 'PROXY' has no host"),
        (
            "no_proxy_return",
            "no return statement routes traffic to a proxy with a PROXY, SOCKS or HTTPS marker",
        ),
    ]
    empty_value = 'function FindProxyForURL(url, host) { return ""; }'
    assert codes(audit_source(empty_value, "blank.pac")) == [
        "unmarked_return",
        "no_proxy_return",
    ]
    mixed = 'function FindProxyForURL(url, host) { return "PROXY p:8080; backup:8080"; }'
    findings = audit_source(mixed, "mixed.pac")
    assert [(f.code, f.severity) for f in findings] == [("unmarked_return", "high")]


def test_dynamic_returns() -> None:
    dynamic = "function FindProxyForURL(url, host) { return selectProxy(host); }"
    findings = audit_source(dynamic, "d.pac")
    assert [(f.code, f.severity) for f in findings] == [("dynamic_return", "medium")]
    assert findings[0].message == (
        "return value is not a string literal; the PAC marker cannot be verified"
    )
    paren = 'function FindProxyForURL(url, host) { return ("PROXY p:8080"); }'
    assert audit_source(paren, "p.pac") == []
    concatenated = 'function FindProxyForURL(url, host) { return "DIRECT" + suffix; }'
    assert [(f.code, f.severity) for f in audit_source(concatenated, "c.pac")] == [
        ("dynamic_return", "medium")
    ]
    template = "function FindProxyForURL(url, host) { return `PROXY ${host}:8080`; }"
    assert codes(audit_source(template, "t.pac")) == ["dynamic_return"]
    empty_return = "function FindProxyForURL(url, host) { return; }"
    assert codes(audit_source(empty_return, "e.pac")) == ["dynamic_return"]
    mixed = (
        "function FindProxyForURL(url, host) { if (host) { return selectProxy(host); } "
        'return "DIRECT"; }'
    )
    assert [(f.code, f.severity) for f in audit_source(mixed, "m.pac")] == [
        ("dynamic_return", "medium"),
        ("direct_return", "high"),
    ]


def test_suspicious_functions_and_ignored_text() -> None:
    text = (
        "// eval('in a comment')\n"
        'var s = "document.write in a string";\n'
        "function FindProxyForURL(url, host) {\n"
        "    var a = decodeURIComponent(host);\n"
        "    new XMLHttpRequest();\n"
        "    var t = atob('eA==');\n"
        "    var h = String.fromCharCode(65);\n"
        "    document.write(a);\n"
        "    window.location = 'http://x';\n"
        "    localStorage.setItem('k', 'v');\n"
        "    fetch(url);\n"
        "    window.eval('x');\n"
        "    var obj = { eval: 1 };\n"
        "    obj.eval(1);\n"
        "    var f = Function('return 1');\n"
        "    return 'PROXY p:8080';\n"
        "}\n"
    )
    findings = audit_source(text, "susp.pac")
    assert [(f.code, f.line) for f in findings] == [
        ("suspicious_function", 4),
        ("suspicious_function", 5),
        ("suspicious_function", 6),
        ("suspicious_function", 7),
        ("suspicious_function", 8),
        ("suspicious_function", 9),
        ("suspicious_function", 10),
        ("suspicious_function", 11),
        ("suspicious_function", 12),
        ("suspicious_function", 15),
    ]
    labels = [f.message for f in findings]
    assert labels == [
        "suspicious function or API 'decodeURIComponent' is used in a PAC file",
        "suspicious function or API 'XMLHttpRequest' is used in a PAC file",
        "suspicious function or API 'atob' is used in a PAC file",
        "suspicious function or API 'String.fromCharCode' is used in a PAC file",
        "suspicious function or API 'document.write' is used in a PAC file",
        "suspicious function or API 'window.location' is used in a PAC file",
        "suspicious function or API 'localStorage' is used in a PAC file",
        "suspicious function or API 'fetch' is used in a PAC file",
        "suspicious function or API 'window.eval' is used in a PAC file",
        "suspicious function or API 'Function' is used in a PAC file",
    ]


def test_tokenizer_handles_comments_escapes_and_lines() -> None:
    text = (
        "// line comment\n"
        "/* block\n"
        "   comment */\n"
        "var a = 'it\\'s';\n"
        'var b = "x\\\\y";\n'
        "var c = `multi\nline`;\n"
        "var d = 42;\n"
    )
    tokens = tokenize(text)
    assert [(t.kind, t.value, t.line) for t in tokens[:6]] == [
        ("ident", "var", 4),
        ("ident", "a", 4),
        ("punct", "=", 4),
        ("string", "it's", 4),
        ("punct", ";", 4),
        ("ident", "var", 5),
    ]
    strings = [(t.value, t.dynamic) for t in tokens if t.kind == "string"]
    assert strings == [("it's", False), ("x\\y", False), ("multi\nline", False)]
    assert tokenize("/* unterminated") == []
    assert tokenize("42")[0] == type(tokenize("42")[0])("number", "42", 1)
    dynamic_tokens = tokenize("`${x}`")
    assert len(dynamic_tokens) == 1
    assert dynamic_tokens[0].dynamic is True
    assert tokenize("/* multi\nline */ var x = 1;")[0].line == 2


def test_audit_file_errors(tmp_path: Path) -> None:
    pac = tmp_path / "clean.pac"
    pac.write_text(
        'function FindProxyForURL(url, host) { return "PROXY p:8080"; }\n', encoding="utf-8"
    )
    assert audit_file(str(pac)) == []
    with pytest.raises(AuditError, match="cannot read"):
        audit_file(str(tmp_path / "missing.pac"))
    binary = tmp_path / "binary.pac"
    binary.write_bytes(b"\xff\xfe")
    with pytest.raises(AuditError, match="cannot read"):
        audit_file(str(binary))


def test_cli_text_and_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    corp = tmp_path / "corp.pac"
    corp.write_text(
        "function FindProxyForURL(url, host) {\n"
        "    if (isPlainHostName(host)) {\n"
        '        return "DIRECT";\n'
        "    }\n"
        '    return "PROXY proxy.corp.example:8080; DIRECT";\n'
        "}\n",
        encoding="utf-8",
    )
    legacy = tmp_path / "legacy.pac"
    legacy.write_text(
        "function FindProxyForURL(url, host) {\n    eval(host);\n    return 'PROXY p:8080';\n}\n",
        encoding="utf-8",
    )
    broken = tmp_path / "broken.pac"
    broken.write_text(
        "function FindProxyForURLEx(url, host) {\n    return 'PROXY p:8080';\n}\n",
        encoding="utf-8",
    )
    assert main([str(corp), str(legacy), str(broken)]) == 1
    out = capsys.readouterr().out
    assert out.startswith("Findings:\n")
    assert (
        "  [critical] missing_findproxyforurl broken.pac:1: "
        "the file does not define a FindProxyForURL function" in out
    )
    assert (
        "  [high] direct_return corp.pac:3: "
        "the return value includes DIRECT; matching traffic bypasses the proxy" in out
    )
    assert (
        "  [high] direct_return corp.pac:5: "
        "the return value includes DIRECT; matching traffic bypasses the proxy" in out
    )
    assert (
        "  [high] suspicious_function legacy.pac:2: "
        "suspicious function or API 'eval' is used in a PAC file" in out
    )
    assert "Summary: 1 critical, 3 high, 0 medium, 0 low - 4 finding(s)" in out

    assert main([str(legacy), "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == 1
    assert payload["findings"] == [
        {
            "code": "suspicious_function",
            "severity": "high",
            "source": "legacy.pac",
            "line": 2,
            "message": "suspicious function or API 'eval' is used in a PAC file",
        }
    ]
    assert payload["summary"] == {"critical": 0, "high": 1, "medium": 0, "low": 0, "total": 1}


def test_cli_clean_and_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    clean = tmp_path / "clean.pac"
    clean.write_text(
        'function FindProxyForURL(url, host) { return "PROXY p:8080"; }\n', encoding="utf-8"
    )
    assert main([str(clean)]) == 0
    assert capsys.readouterr().out.strip() == "No findings."
    assert main([str(tmp_path / "missing.pac")]) == 2
    err = capsys.readouterr().err
    assert "pac-audit: error:" in err
    assert "cannot read" in err
    binary = tmp_path / "binary.pac"
    binary.write_bytes(b"\xff\xfe")
    assert main([str(binary)]) == 2
    assert "cannot read" in capsys.readouterr().err


def test_version_and_module_entry_point(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ == "0.1.0"
    assert "pac-audit 0.1.0" in capsys.readouterr().out
    root = Path(__file__).resolve().parent.parent
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    completed = subprocess.run(
        [sys.executable, "-m", "pac_audit", "--version"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert completed.returncode == 0
    assert "pac-audit 0.1.0" in completed.stdout
