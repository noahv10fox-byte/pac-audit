# Changelog

## [0.1.0] - 2026-12-16

### Added
- `pac-audit` command for proxy PAC files.
- Lightweight JavaScript scanner that removes comments, reads string literals
  and keeps line numbers without executing code.
- Checks for a missing `FindProxyForURL`, returns that include `DIRECT`,
  unmarked or empty proxy entries, entries without a host, dynamic return
  values, files without a proxy return and suspicious functions or APIs.
- Text and JSON output with `schema_version` 1.
