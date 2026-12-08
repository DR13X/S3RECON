```
██████╗ ██████╗  ██╗██████╗ ██╗  ██╗
██╔══██╗██╔══██╗███║╚════██╗╚██╗██╔╝
██║  ██║██████╔╝╚██║ █████╔╝ ╚███╔╝ 
██║  ██║██╔══██╗ ██║ ╚═══██╗ ██╔██╗ 
██████╔╝██║  ██║ ██║██████╔╝██╔╝ ██╗
╚═════╝ ╚═╝  ╚═╝ ╚═╝╚═════╝ ╚═╝  ╚═╝
          S 3 R E C O N
   ── cloud storage exposure recon ──
        by DR13X  ·  v1.1.0
```

<p align="center">
  <img src="https://img.shields.io/badge/STATUS-AUTHORIZED_USE_ONLY-critical?style=for-the-badge&labelColor=0d1117" alt="authorized"/>
  <img src="https://img.shields.io/badge/MODE-METADATA_ONLY-00ff41?style=for-the-badge&labelColor=0d1117" alt="metadata"/>
  <img src="https://img.shields.io/badge/OPS-NON_DESTRUCTIVE-00ff41?style=for-the-badge&labelColor=0d1117" alt="safe"/>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10+-blue?logo=python&logoColor=white" alt="python"/>
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="license"/>
  <img src="https://img.shields.io/badge/version-1.1.0-green" alt="version"/>
  <img src="https://img.shields.io/badge/cloud-S3%20%7C%20GCS%20%7C%20Azure-orange" alt="cloud"/>
</p>

---

```
┌─────────────────────────────────────────────────────────────┐
│  [!]  RULE ZERO                                              │
│                                                             │
│  Only scan buckets / containers YOU own or have explicit,  │
│  written authorization to assess. No exceptions.            │
│  Unauthorized scanning is illegal and against ToS.          │
└─────────────────────────────────────────────────────────────┘
```

**S3RECON** is a DR13X tooling module for **authorized** cloud storage exposure reconnaissance.  
It probes Amazon S3, Google Cloud Storage, and Azure Blob — **metadata only**, no object downloads, no writes, no credential harvesting.

Built for AppSec researchers, cloud auditors, and red teamers who need clean, scope-controlled signals — not noise.

---

## `./why`

Most bucket scanners are either reckless or noisy. S3RECON is neither.

| Signal | How S3RECON handles it |
|--------|------------------------|
| Content download | **Never** by default |
| PUT / POST / DELETE | **Hard-blocked** |
| Scope | Domain + bucket allowlists enforced |
| Probing | HEAD-first → GET fallback, region-aware |
| Credentials | Never collected — Authorization stripped |
| Output | Risk-ranked findings + remediation text |

```
[+] HEAD first          [+] shared HTTP client
[+] region redirects    [+] rate limits + workers
[+] min-risk filters    [+] exit code 2 on HIGH/CRIT
```

---

## `./arsenal`

**Providers**
- Amazon S3  
- Google Cloud Storage  
- Azure Blob Storage  
- Extensible registry for more

**Discovery**
- Domain seeds · wordlists · naming patterns · passive candidates

**Assessment**
- Public listable · public readable · access denied · non-existent

**Output formats**
- Table · JSON · CSV · Markdown · HTML

---

## `./install`

```bash
git clone https://github.com/DR13X/S3RECON.git
cd S3RECON
python -m venv .venv && source .venv/bin/activate
pip install -e .
```

```bash
# verify
s3recon version
# → S3RECON 1.1.0
```

---

## `./ops` — quick start

```bash
# 1. define your scope (mandatory mindset)
cp scope.example.yaml scope.yaml
# edit: only resources you are authorized to touch

# 2. generate candidates
s3recon discover --target example.com --provider s3

# 3. single target probe
s3recon inspect --target example-assets --provider s3

# 4. full recon run
s3recon scan --target example.com --scope scope.yaml --format html -o report.html

# 5. cut the noise
s3recon scan -t example.com --scope scope.yaml --hide-noise
s3recon scan -t example.com --scope scope.yaml --min-risk medium
```

Starter wordlist: `examples/wordlist-small.txt`

---

## `./cli`

| Command | Role |
|---------|------|
| `s3recon discover` | Enumerate candidate names in scope |
| `s3recon inspect` | Probe one explicit target |
| `s3recon scan` | Discover + assess |
| `s3recon report` | Re-format prior JSON output |
| `s3recon version` | Print build |

**Exit codes**

| Code | Meaning |
|------|---------|
| `0` | Clean run — no high/critical in filtered set |
| `1` | Config / usage error |
| `2` | High or critical findings present |
| `130` | Operator interrupt |

---

## `./config`

```yaml
scope:
  domains: [example.com]
  buckets: [example-assets]
  allow_any: false          # leave this false unless you know why

scan:
  rate_limit: 5
  timeout: 10
  workers: 5

safety:
  metadata_only: true
  destructive_operations: false
  require_scope: true
```

---

## `./risk_matrix`

| Level | Signal |
|-------|--------|
| **CRITICAL** | Publicly writable / severe exposure |
| **HIGH** | Publicly readable |
| **MEDIUM** | Public listing |
| **LOW** | Ambiguous signal |
| **INFO** | No public exposure confirmed |

Every finding ships with remediation text — not just a status code.

---

## `./safety_model`

```
[x] no destructive operations
[x] no content download by default
[x] no credential handling
[x] scope-controlled targeting
[x] rate limiting + timeouts
[x] Authorization headers stripped on every request
```

Full policy → [SECURITY.md](SECURITY.md)

---

## `./dev`

```bash
pip install -e ".[dev]"
make test
make lint
```

---

## `./operator`

```
$ whoami
DR13X  ·  DRACXX

$ cat /etc/motd
AppSec Researcher | Web Pentesting & Vulnerability Disclosure
Python Security Tooling | Authorized recon only
```

Part of the DR13X toolkit line. Built for people who read the scope twice before they fire a request.

---

## `./license`

MIT — see [LICENSE](LICENSE).

---

```
┌─────────────────────────────────────────────────────────────┐
│  DISCLAIMER                                                  │
│                                                             │
│  Authorized security assessment only.                       │
│  Written authorization required for any system you do not   │
│  own. Misuse may violate law and provider terms of service. │
│                                                             │
│              stay sharp · stay legal · stay scoped          │
└─────────────────────────────────────────────────────────────┘
```

<p align="center">
  <sub>DR13X · S3RECON · cloud exposure recon · v1.1.0</sub>
</p>
