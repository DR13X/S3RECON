# Changelog

## 1.1.0 — 2026-12-08

### Fixed
- HTTP layer reuses a shared AsyncClient instead of one client per request
- Config User-Agent is applied to outbound requests
- S3 probing follows `x-amz-bucket-region` redirects
- Authorization headers are always stripped

### Improved
- HEAD-first probing with GET fallback
- Faster S3 checks (primary endpoints first)
- CLI `--min-risk` and `--hide-noise`
- Exit code 2 on high/critical findings
- Clean HTTP client shutdown after scan/inspect
- Expanded candidate patterns and docs

### Safety
- Destructive operations remain forced off
- Content download remains off by default

## 1.0.0 — 2026-10-06

- Initial public release (S3, GCS, Azure Blob)
