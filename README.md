# pac-audit

Analyze proxy PAC (proxy auto-config) files offline. Read JavaScript PAC files
and report a missing `FindProxyForURL` function, returns that include `DIRECT`,
proxy egress entries without a `PROXY`/`SOCKS`/`HTTPS` marker, entries without
a host, dynamic return values, files that never route traffic to a proxy and
suspicious functions or browser APIs.

## Install

```console
$ python -m pip install -e .
$ pac-audit --version
pac-audit 0.1.0
```

Python 3.10 or newer. Uses only the standard library. The tool reads the PAC
source as text; it does not run JavaScript.

## Usage

```console
$ pac-audit [--format text|json] FILE ...
```

Example with the included PAC files:

```console
$ pac-audit examples/corp.pac examples/legacy.pac examples/broken.pac
Findings:
  [critical] missing_findproxyforurl broken.pac:1: the file does not define a FindProxyForURL function
  [high] direct_return corp.pac:4: the return value includes DIRECT; matching traffic bypasses the proxy
  [high] direct_return corp.pac:7: the return value includes DIRECT; matching traffic bypasses the proxy
  [high] direct_return corp.pac:10: the return value includes DIRECT; matching traffic bypasses the proxy
  [high] unmarked_return corp.pac:12: return entry 'proxy-backup.corp.example:3128' does not start with a PAC marker (PROXY, SOCKS, HTTPS or DIRECT)
  [high] suspicious_function legacy.pac:3: suspicious function or API 'decodeURIComponent' is used in a PAC file
  [high] direct_return legacy.pac:10: the return value includes DIRECT; matching traffic bypasses the proxy
  [high] suspicious_function legacy.pac:14: suspicious function or API 'eval' is used in a PAC file
  [high] suspicious_function legacy.pac:15: suspicious function or API 'document.write' is used in a PAC file

Summary: 1 critical, 8 high, 0 medium, 0 low - 9 finding(s)
```

The command exits with 1 because it found critical or high findings. Input
with no findings prints `No findings.` and exits 0. Findings are sorted by
severity, then by file name, line and code.

`--format json` prints a document with `schema_version` 1, the `findings` list
and a `summary`. One finding object looks like this:

```json
{
  "code": "direct_return",
  "severity": "high",
  "source": "corp.pac",
  "line": 4,
  "message": "the return value includes DIRECT; matching traffic bypasses the proxy"
}
```

For the example files the summary is
`{"critical": 1, "high": 8, "medium": 0, "low": 0, "total": 9}`.

## Checks

The PAC source is split into identifiers, strings, numbers and punctuation.
Comments (`//` and `/* ... */`) are skipped. String escapes such as `\'`, `\\`
and `\"` are decoded. Line numbers are 1-based and count all lines, including
comments and multi-line strings.

`FindProxyForURL` is recognized as `function FindProxyForURL(...)` or
`FindProxyForURL = function(...)`. Return checks use only the body of that
function. Suspicious functions are checked in the whole file. Comments and
string literals are not treated as code.

| Code | Severity | Condition |
| --- | --- | --- |
| `missing_findproxyforurl` | critical | The file does not define `FindProxyForURL`. Reported on line 1. |
| `direct_return` | high | A return value includes a `DIRECT` entry. |
| `unmarked_return` | high | A return entry does not start with `PROXY`, `HTTP`, `HTTPS`, `SOCKS`, `SOCKS4`, `SOCKS5` or `DIRECT`, or the return value is empty. |
| `invalid_proxy_entry` | high | A `PROXY`/`SOCKS`/`HTTPS` entry has no host, for example `"PROXY"`. |
| `no_proxy_return` | high | `FindProxyForURL` has no return statement, or all literal returns only use `DIRECT` or unmarked entries. |
| `dynamic_return` | medium | A return value is not a plain string literal, for example a function call, a concatenation or a template with `${...}`. |
| `suspicious_function` | high | The code uses a listed function or API. |

Return values are split on `;`. Each entry is trimmed, and its first word
(upper-cased) is the marker. `DIRECT` inside a list such as
`"PROXY proxy:8080; DIRECT"` produces `direct_return` because traffic for the
matched rule can fall back to a direct connection.

Suspicious functions and APIs: `eval`, `Function`, `setTimeout`, `setInterval`,
`importScripts`, `XMLHttpRequest`, `ActiveXObject`, `WebSocket`, `fetch`,
`atob`, `btoa`, `unescape`, `decodeURIComponent`, `String.fromCharCode`,
`document.write`, `document.writeln`, `document.cookie`, `window.location`,
`window.open`, `window.eval`, `localStorage`, `sessionStorage` and `indexedDB`.
Method calls on other objects, such as `obj.eval()`, are not reported unless
the listed name matches a rule above.

When `FindProxyForURL` is missing, return checks are skipped and only
`missing_findproxyforurl` and suspicious function findings are reported.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | All files were read and have no critical or high findings. |
| `1` | At least one critical or high finding. |
| `2` | Unreadable file, binary file or bad arguments. |

## Limits

- The analyzer is a token scanner, not a JavaScript interpreter. It does not
  execute the PAC, resolve host names, test `dnsDomainIs`/`isInNet`/
  `shExpMatch` logic, or validate that proxies and ports are reachable.
- Regular expression literals are not parsed. A `/.../` literal that contains
  quotes, `//` or `/*` can confuse the scanner. Split or simplify such
  expressions before the audit.
- Return values are only understood when they are plain string literals or one
  literal in parentheses. Conditional expressions, variables, helper
  functions and string concatenation are reported as `dynamic_return` and are
  not analyzed further.
- Branches are not evaluated. Every `return` in `FindProxyForURL` that returns
  `DIRECT` is reported, even when a preceding branch makes it unreachable.
- Helper functions are not followed. A proxy decision computed in another
  function and returned as a variable is not checked.
- The suspicious function list is a static heuristic. Obfuscated code,
  encoded strings and logic written without the listed APIs are not detected.
- Lines for `missing_findproxyforurl` are always line 1.
- JSON output uses `schema_version` 1; new keys may be added without removing
  or renaming existing keys.

## Development

```console
$ python -m pip install -e ".[dev]"
$ ruff check .
$ ruff format --check .
$ mypy src
$ pytest --cov=pac_audit --cov-fail-under=85
```

CI runs these checks with Python 3.10, 3.11 and 3.12 on branches and on `v*`
tags. The `Release` workflow checks the tag against `pyproject.toml`, builds
the wheel and sdist, and creates the GitHub release.

## License

MIT. See [LICENSE](LICENSE).
