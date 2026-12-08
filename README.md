# S3RECON

```
   _____ ____  ____  ______________  _   __
  / ___// __ \/ __ \/ ____/ ____/ | / /  / /
  \__ \/ / / / /_/ / __/ / __/ /  |/ /  / /
 ___/ / /_/ / _, _/ /___/ /___/ /|  /  / /
/____/\____/_/ |_/_____/_____/_/ |_/  /_/
```

**Authorized cloud-storage exposure reconnaissance and auditing tool**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Version](https://img.shields.io/badge/version-1.1.0-green.svg)](CHANGELOG.md)

> **Only scan cloud resources that you own or have explicit authorization to assess.**

S3RECON helps security researchers and cloud engineers identify potentially publicly accessible cloud storage (**Amazon S3**, **Google Cloud Storage**, **Azure Blob Storage**) using **metadata-only**, **non-destructive** checks.

## Why S3RECON?

| Principle | Behavior |
|-----------|----------|
| Metadata-only | No automatic content download |
| Non-destructive | No PUT / POST / DELETE |
| Scope-first | Allowlists for domains and buckets |
| Efficient probing | HEAD first, region-aware redirects, shared HTTP client |
| Clear risk model | Critical through Informational with remediation text |

## Features

- **Providers:** Amazon S3, GCS, Azure Blob (extensible registry)
- **Discovery:** Domain seeds, wordlists, naming patterns, passive candidates
- **Assessment:** Public listable / readable, access denied, non-existent
- **Safety:** Scope allowlists, rate limiting, retries, no credentials collected
- **Output:** Table, JSON, CSV, Markdown, HTML
- **CLI:** `--min-risk`, `--hide-noise`, exit code `2` on high/critical findings

## Installation

```bash
git clone https://github.com/DR13X/S3RECON.git
cd S3RECON
python -m venv .venv && source .venv/bin/activate
pip install -e .
```

## Quick Start

```bash
cp scope.example.yaml scope.yaml
# Edit scope.yaml — only authorized resources

s3recon discover --target example.com --provider s3
s3recon inspect --target example-assets --provider s3
s3recon scan --target example.com --scope scope.yaml --format html -o report.html

# Filters
s3recon scan -t example.com --scope scope.yaml --hide-noise
s3recon scan -t example.com --scope scope.yaml --min-risk medium
```

Wordlist example: `examples/wordlist-small.txt`

## CLI Commands

| Command | Description |
|---------|-------------|
| `s3recon discover` | Generate candidate names within scope |
| `s3recon inspect` | Assess a single explicit target |
| `s3recon scan` | Full discovery + permission assessment |
| `s3recon report` | Re-format prior JSON results |
| `s3recon version` | Show version |

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Completed; no high/critical in filtered results |
| 1 | Usage / config error |
| 2 | High or critical findings present |
| 130 | Interrupted |

## Configuration

```yaml
scope:
  domains: [example.com]
  buckets: [example-assets]
  allow_any: false

scan:
  rate_limit: 5
  timeout: 10
  workers: 5

safety:
  metadata_only: true
  destructive_operations: false
  require_scope: true
```

## Risk Methodology

| Level | Meaning |
|-------|---------|
| Critical | Publicly writable / severe exposure |
| High | Publicly readable |
| Medium | Public listing |
| Low | Ambiguous signal |
| Informational | No public exposure confirmed |

## Security Model

- No destructive operations
- No content download by default
- No credential handling (Authorization headers stripped)
- Scope-controlled targeting
- Rate limiting and timeouts

See [SECURITY.md](SECURITY.md).

## Development

```bash
pip install -e ".[dev]"
make test
make lint
```

## License

MIT — see [LICENSE](LICENSE).

## Disclaimer

For authorized security assessment only. Obtain written authorization before scanning systems you do not own.
