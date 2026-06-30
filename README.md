# pqcscan

Post-Quantum Cryptography assessment and scanning tool.

`pqcscan` orchestrates PQC assessment across source code, TLS/SSH endpoints,
dependencies, binaries, and documents, and exports CycloneDX CBOM + HTML/Markdown
reports.

## Installation

```bash
go install github.com/pqc-assessment/pqcscan/cmd/pqcscan@latest
```

Or build from source:

```bash
git clone https://github.com/pqc-assessment/pqcscan
cd pqcscan
make build
# binary is at ./bin/pqcscan
```

## Quick Start

```bash
# Scan a host for TLS/SSH PQC readiness
pqcscan scan --target example.com:443 --modules tls,ssh

# Scan a source code repository
pqcscan scan --target ./my-project --modules fs,source,deps

# Output JSON report
pqcscan scan --target example.com:443 --output result.json --format json

# Generate HTML report from scan result
pqcscan report --input result.json --output report.html --format html

# Export CycloneDX CBOM
pqcscan cbom --input result.json --output cbom.json --format json
```

## Architecture

```
                          ┌─────────────────────────────┐
                          │       pqcscan CLI            │
                          │  (cobra command dispatcher)  │
                          └──────────────┬──────────────┘
                                         │
                          ┌──────────────▼──────────────┐
                          │   Core Scanning Orchestrator │
                          │  (pkg/scanner/registry.go)  │
                          └──────────────┬──────────────┘
                                         │
        ┌──────────┬──────────┬──────────┼──────────┬──────────┐
        │          │          │          │          │          │
   ┌────▼───┐ ┌───▼────┐ ┌───▼────┐ ┌───▼────┐ ┌───▼────┐ ┌───▼────┐
   │  TLS   │ │  SSH   │ │Source  │ │  Deps  │ │Binary  │ │  Doc   │
   │Module │ │Module │ │Module │ │Module │ │Module │ │Module │
   └────┬───┘ └───┬────┘ └───┬────┘ └───┬────┘ └───┬────┘ └───┬────┘
        │          │          │          │          │          │
        └──────────┴──────────┴──────────┼──────────┴──────────┘
                                         │
                          ┌──────────────▼──────────────┐
                          │     Shared cryptoutil        │
                          │  (pkg/cryptoutil/cryptoutil) │
                          └──────────────┬──────────────┘
                                         │
                          ┌──────────────▼──────────────┐
                          │     Assessment Engine        │
                          │  (pkg/assess/assess.go)      │
                          │  QRAMM scoring + compliance  │
                          └──────────────┬──────────────┘
                                         │
                          ┌──────────────▼──────────────┐
                          │       Output Modules         │
                          │  CBOM (pkg/cbom) | Report    │
                          │  (pkg/report)                │
                          └─────────────────────────────┘
```

## Modules

| Module | Target | Description |
|--------|--------|-------------|
| `tls` | Host | TLS/SSL configuration and certificate analysis |
| `ssh` | Host | SSH server banner and algorithm analysis |
| `source` | Repo, Filesystem | Source code crypto pattern detection |
| `deps` | Repo, Filesystem | Dependency manifest scanning |
| `binary` | Filesystem | Compiled binary crypto symbol detection |
| `doc` | Document | PDF/Markdown/text crypto reference scanning |
| `fs` | Filesystem | Certificate and config file discovery |

## Assessment Model

Findings flow through the canonical types in `pkg/model/model.go`:

- `Finding` — atomic output from any module
- `Asset` — the thing that was scanned (host, file, dependency)
- `QuantumRisk` — PQC readiness assessment
- `Recommendation` — suggested remediation
- `ScanResult` — aggregated findings from one scan
- `Assessment` — maturity score, dimension scores, compliance mapping
- `CBOMItem` — CycloneDX crypto-BOM entry

## Compliance Mapping

The assessment engine maps findings to:

- NIST SP 800-208
- FIPS 203 (ML-KEM)
- FIPS 204 (ML-DSA)
- FIPS 205 (SLH-DSA)
- CNSA 2.0

## License

Apache 2.0. See [LICENSE](LICENSE).

Third-party license notices in [LICENSE.third-party](LICENSE.third-party).
