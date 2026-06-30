# pqcscan Tutorial

A step-by-step guide to scanning your projects for Post-Quantum Cryptography
readiness using `pqcscan`.

## Table of Contents

- [What is pqcscan?](#what-is-pqcscan)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Scanning](#scanning)
  - [Scan a Source Code Repository](#scan-a-source-code-repository)
  - [Scan a Host (TLS/SSH)](#scan-a-host-tlsssh)
  - [Scan a Single File](#scan-a-single-file)
  - [Scan a Document](#scan-a-document)
  - [Select Specific Modules](#select-specific-modules)
- [Understanding Output](#understanding-output)
  - [Scan Result (JSON)](#scan-result-json)
  - [Assessment Score](#assessment-score)
  - [Risk Level](#risk-level)
  - [QRAMM Dimension Scores](#qramm-dimension-scores)
  - [Compliance Status](#compliance-status)
- [Generating Reports](#generating-reports)
  - [HTML Report](#html-report)
  - [Markdown Report](#markdown-report)
- [Exporting CBOM](#exporting-cbom)
- [Configuration](#configuration)
- [CI Integration](#ci-integration)
- [Module Reference](#module-reference)
- [Troubleshooting](#troubleshooting)

---

## What is pqcscan?

`pqcscan` is a Go CLI tool that scans your project for cryptographic assets and
assesses their readiness for the post-quantum era. It detects:

- Classical-only algorithms (RSA, ECDSA, DSA) vulnerable to quantum attacks
- Hybrid PQC implementations (classical + post-quantum)
- Native PQC algorithms (ML-KEM, ML-DSA, SLH-DSA)
- Unknown dependencies that need manual review

It produces:

- **Findings** — per-asset quantum risk assessments
- **Assessment** — overall score (0-100), risk level, QRAMM maturity dimensions
- **Reports** — HTML or Markdown for sharing with stakeholders
- **CBOM** — CycloneDX Crypto-BOM for inventory management

---

## Installation

### From source

```bash
git clone https://github.com/pqc-assessment/pqcscan
cd pqcscan
make build
# Binary is at ./bin/pqcscan
```

### Prerequisites

- Go 1.24 or later
- (Optional) `golangci-lint` for linting

### Verify installation

```bash
pqcscan version
# Output: pqcscan version dev
```

---

## Quick Start

Scan your current project in three steps:

```bash
# 1. Scan your project
pqcscan scan ./my-project --output result.json --format json

# 2. Generate an HTML report
pqcscan report --input result.json --output report.html --format html

# 3. Open the report
open report.html   # macOS
xdg-open report.html  # Linux
```

---

## Scanning

### Scan a Source Code Repository

The most common use case — scan a full project for crypto usage:

```bash
pqcscan scan ./my-project
```

This runs all relevant modules against the project directory. `pqcscan`
automatically detects the target type (directory, host, file) and dispatches
to the appropriate modules.

### Scan a Host (TLS/SSH)

Check a remote server's TLS and SSH configuration:

```bash
# Scan HTTPS server
pqcscan scan example.com:443 --modules tls

# Scan SSH server
pqcscan scan example.com:22 --modules ssh

# Scan both
pqcscan scan example.com:443 --modules tls,ssh
```

### Scan a Single File

Scan a specific file (certificate, document, or binary):

```bash
# Scan a certificate
pqcscan scan ./certs/server.pem --modules fs

# Scan a PDF document for crypto references
pqcscan scan ./docs/architecture.pdf --modules doc

# Scan a compiled binary
pqcscan scan ./bin/myapp --modules binary
```

### Scan a Document

Find cryptographic references in documentation:

```bash
pqcscan scan ./docs/security-policy.md --modules doc
pqcscan scan ./docs/architecture.pdf --modules doc
pqcscan scan ./docs/config.txt --modules doc
```

### Select Specific Modules

By default, `pqcscan` runs all modules that match the target type. Use
`--modules` to run only specific ones:

```bash
# Only check dependencies
pqcscan scan ./my-project --modules deps

# Only check source code
pqcscan scan ./my-project --modules source

# Only check certificates and config files
pqcscan scan ./my-project --modules fs

# Combine specific modules
pqcscan scan ./my-project --modules fs,source,deps
```

---

## Understanding Output

### Scan Result (JSON)

The raw scan output is a JSON `ScanResult`:

```bash
pqcscan scan ./my-project --format json
```

```json
{
  "target": "./my-project",
  "started": "2026-06-30T04:00:00Z",
  "finished": "2026-06-30T04:00:05Z",
  "findings": [
    {
      "id": "deps:go.sum:library:golang.org/x/crypto",
      "module": "deps",
      "asset": {
        "type": "dependency",
        "location": "golang.org/x/crypto",
        "metadata": {
          "manifest": "go.sum",
          "version": "v0.21.0",
          "pqc_readiness": "classical-only",
          "catalog_name": "golang.org/x/crypto (Go extended stdlib)"
        }
      },
      "severity": "high",
      "title": "classical-only PQC readiness: golang.org/x/crypto",
      "description": "Go x/crypto provides classical cryptographic primitives (Ed25519, RSA, ECDH, scrypt, bcrypt). No PQC support.",
      "quantum_risk": {
        "level": "high",
        "reason": "Go x/crypto provides classical cryptographic primitives...",
        "algorithm": "golang.org/x/crypto",
        "standard_ref": ""
      },
      "recommendations": [
        {
          "title": "Review dependency manually",
          "description": "Check whether golang.org/x/crypto uses classical or post-quantum cryptographic algorithms.",
          "action": "review"
        }
      ],
      "discovered_at": "2026-06-30T04:00:01Z"
    }
  ],
  "modules_run": ["binary", "deps", "fs", "source"]
}
```

### Assessment Score

The assessment converts findings into a **Quantum Readiness Score (0-100)**:

| Score | Meaning |
|-------|---------|
| 90-100 | Excellent — project is mostly PQC-ready or uses neutral dependencies |
| 70-89 | Good — some classical crypto present, migration recommended |
| 40-69 | Moderate — significant classical crypto usage, migration needed |
| 0-39 | Critical — heavy reliance on quantum-vulnerable cryptography |

The score is **normalized** — it scales with project size and won't floor to 0
just because you have many dependencies:

```
score = 100 × (1 - totalPenalty / maxPenalty)
```

Where penalty weights are:
- Critical finding: 10
- High finding: 5
- Medium finding: 2
- Low finding: 1
- Unknown finding: 0.5
- Info finding: 0

### Risk Level

The risk level represents **urgency of action**:

| Risk | Trigger | Action |
|------|---------|--------|
| `critical` | Any critical finding OR >5 high findings | Immediate migration required |
| `high` | Any high finding | Prioritize migration |
| `medium` | >3 medium findings | Plan migration |
| `low` | Only low/info findings | Monitor and maintain |

### QRAMM Dimension Scores

The assessment breaks down readiness into four **QRAMM maturity dimensions**,
each scored 0-25:

| Dimension | What it measures |
|-----------|-----------------|
| **Governance** | Policy compliance and governance maturity for PQC migration |
| **Tooling** | PQC tooling coverage based on cryptographic asset analysis |
| **People** | Team readiness and PQC expertise (requires manual assessment) |
| **Roadmap** | Migration roadmap maturity based on remaining classical-only assets |

### Compliance Status

Findings are mapped to post-quantum standards:

| Standard | Scope |
|----------|-------|
| NIST SP 800-208 | General PQC migration guidance |
| FIPS 203 | ML-KEM (key encapsulation mechanism / Kyber) |
| FIPS 204 | ML-DSA (digital signature algorithm / Dilithium) |
| FIPS 205 | SLH-DSA (stateless hash-based signature / SPHINCS+) |
| CNSA 2.0 | NSA's Commercial National Security Algorithm Suite 2.0 |

---

## Generating Reports

### HTML Report

Generate a visual HTML report for sharing:

```bash
pqcscan report --input result.json --output report.html --format html
```

The HTML report includes:
- Summary with score and risk badge
- QRAMM dimension score table
- Compliance status matrix
- Prioritized recommendations

### Markdown Report

Generate a Markdown report for documentation:

```bash
pqcscan report --input result.json --output report.md --format md
```

---

## Exporting CBOM

Export a **CycloneDX Crypto-BOM** for cryptographic asset inventory:

```bash
# Export as JSON (default)
pqcscan cbom --input result.json --output cbom.json

# Export as XML
pqcscan cbom --input result.json --output cbom.xml --format xml
```

The CBOM includes:
- Tool metadata (pqcscan version, timestamp)
- Components for each cryptographic asset
- Crypto-properties extension (algorithm, PQC readiness)
- Compliance-relevant classifications

---

## Configuration

Create a `.pqcscan.yaml` in your project root to customize scanning:

```yaml
# .pqcscan.yaml
modules:
  # Disable specific modules
  binary:
    enabled: false
  # Configure module policy
  deps:
    enabled: true
    policy:
      # Ignore specific dependencies
      ignore: "github.com/some/legacy-package"
  source:
    enabled: true
    policy:
      # Additional regex patterns
      custom_rules: |
        my_crypto_func:\s*classical-only:\s*Custom crypto function
```

When no config file exists, all modules are enabled by default (opt-out
semantics).

---

## CI Integration

### GitHub Actions

Add to `.github/workflows/pqc.yml`:

```yaml
name: PQC Assessment

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  pqcscan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-go@v5
        with:
          go-version: "1.24"

      - name: Build pqcscan
        run: go build -o pqcscan ./cmd/pqcscan/

      - name: Scan project
        run: |
          ./pqcscan scan ./ --output result.json --format json

      - name: Check score threshold
        run: |
          SCORE=$(jq '.score' result.json)
          if [ "$SCORE" -lt 50 ]; then
            echo "PQC readiness score $SCORE is below threshold (50)"
            echo "Review report and prioritize migration"
            exit 1
          fi

      - name: Generate report
        run: |
          ./pqcscan report --input result.json --output report.html --format html

      - uses: actions/upload-artifact@v4
        with:
          name: pqcscan-report
          path: |
            report.html
            result.json
```

### GitLab CI

```yaml
pqc-assessment:
  stage: test
  image: golang:1.24
  script:
    - go build -o pqcscan ./cmd/pqcscan/
    - ./pqcscan scan ./ --output result.json --format json
    - ./pqcscan report --input result.json --output report.html --format html
    - SCORE=$(jq '.score' result.json)
    - |
      if [ "$SCORE" -lt 50 ]; then
        echo "PQC readiness score $SCORE is below threshold"
        exit 1
      fi
  artifacts:
    paths:
      - report.html
      - result.json
```

### Jenkins

```groovy
stage('PQC Assessment') {
    steps {
        sh 'go build -o pqcscan ./cmd/pqcscan/'
        sh './pqcscan scan ./ --output result.json --format json'
        sh './pqcscan report --input result.json --output report.html --format html'
        script {
            def score = readJSON(file: 'result.json').score
            if (score < 50) {
                error("PQC readiness score ${score} is below threshold (50)")
            }
        }
    }
}
```

---

## Module Reference

### `fs` — File System & Certificate Discovery

| Target | What it finds |
|--------|---------------|
| Directory | `.pem`, `.crt`, `.key`, `.cnf`, `.conf`, `.yaml`, `.yml`, `.json`, `.env` files |
| File | X.509 certificate parsing, quantum risk assessment |

**Example:**
```bash
pqcscan scan ./certs/ --modules fs
```

### `tls` — TLS/SSL Analysis

| Target | What it finds |
|--------|---------------|
| `host:port` | Protocol version, cipher suites, certificate chain, quantum risk |

**Example:**
```bash
pqcscan scan example.com:443 --modules tls
```

### `ssh` — SSH Analysis

| Target | What it finds |
|--------|---------------|
| `host:port` | Banner, host key algorithms, KEX algorithms, ciphers, MACs |

**Example:**
```bash
pqcscan scan example.com:22 --modules ssh
```

### `source` — Source Code Analysis

| Target | What it finds |
|--------|---------------|
| Directory | Crypto API usage in `.go`, `.py`, `.java`, `.js`, `.ts`, `.c`, `.cpp`, `.h` |
| File | Regex pattern matches for known crypto APIs |

**Example:**
```bash
pqcscan scan ./src/ --modules source
```

### `deps` — Dependency Analysis

| Target | What it finds |
|--------|---------------|
| Directory | `go.sum`, `package-lock.json`, `requirements.txt`, `pom.xml`, `Gemfile.lock`, `Cargo.lock` |
| File | Direct manifest parsing (if filename matches a known manifest) |

**Example:**
```bash
pqcscan scan ./ --modules deps
```

### `binary` — Binary Analysis

| Target | What it finds |
|--------|---------------|
| ELF binary | Crypto symbols in `.symtab`, linked libraries |
| Mach-O binary | Crypto symbols in `__TEXT,__text` sections |
| PE binary | Imported crypto DLLs |

**Example:**
```bash
pqcscan scan ./bin/myapp --modules binary
```

### `doc` — Document Analysis

| Target | What it finds |
|--------|---------------|
| `.md`, `.txt` | Algorithm names, key lengths, protocol references |
| `.pdf` | Extracted text with crypto pattern matching |

**Example:**
```bash
pqcscan scan ./docs/ --modules doc
```

---

## Troubleshooting

### "No findings" or empty results

**Cause:** Modules are disabled by default when no config exists and the target
type doesn't match.

**Fix:** Ensure you're targeting the right path type:
```bash
# For dependency scanning, target the directory containing go.sum
pqcscan scan ./ --modules deps

# For source scanning, target the source directory
pqcscan scan ./src/ --modules source
```

### Score is always 0

**Cause (pre-fix):** Old versions had an additive penalty model that clamped
to 0 for projects with many dependencies.

**Fix:** Update to the latest version which uses a normalized scoring model.

### "Manifest not found" errors

**Cause:** The `deps` module looks for manifest files by name in the target
directory. If your manifests are in a subdirectory, target that directory
directly.

```bash
# Instead of:
pqcscan scan ./ --modules deps
# Use:
pqcscan scan ./subdir/ --modules deps
```

### Scan is slow on large projects

**Fix:** Use `--modules` to run only the modules you need, and target
specific subdirectories:
```bash
# Fast: only check dependencies
pqcscan scan ./ --modules deps

# Fast: only check source code
pqcscan scan ./src/ --modules source
```

### TLS scan fails with connection error

**Cause:** The target host is unreachable or doesn't support TLS.

**Fix:** Verify connectivity first:
```bash
openssl s_client -connect example.com:443
```

---

## Example Workflow

### Full project assessment

```bash
# 1. Build pqcscan
make build

# 2. Scan the project
./bin/pqcscan scan ./ --output result.json --format json

# 3. View the score
jq '.score' result.json

# 4. Generate HTML report
./bin/pqcscan report --input result.json --output report.html --format html

# 5. Export CBOM
./bin/pqcscan cbom --input result.json --output cbom.json

# 6. Open report
open report.html
```

### Targeted source code audit

```bash
# Scan only Go source files for crypto usage
./bin/pqcscan scan ./ --modules source --output source-result.json

# Check findings
jq '.findings[] | select(.severity == "high" or .severity == "critical")' source-result.json
```

### Continuous monitoring

```bash
#!/bin/bash
# Run in CI and fail if score drops below threshold
SCORE=$(./bin/pqcscan scan ./ --format json | jq '.score')
echo "PQC Readiness Score: $SCORE"

if [ "$SCORE" -lt 50 ]; then
    echo "FAIL: Score $SCORE is below threshold (50)"
    ./bin/pqcscan report --input result.json --output report.html
    exit 1
fi
```
