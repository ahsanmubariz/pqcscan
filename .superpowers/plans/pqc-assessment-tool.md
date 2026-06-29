# Implementation Plan: PQC Assessment & Scanning Tool

**Source spec:** `brief.md`
**Language:** Go
**Integration strategy:** Fork-and-adapt upstream projects into the monorepo
**Branch:** `pqc-assessment-tool` (base: `8cfc109`)
**Execution mode:** Subagent-Driven Development (one fresh implementer + reviewer per task)

## Goal

Build a Go CLI (`pqcscan`) that orchestrates Post-Quantum Cryptography assessment across source code, TLS/SSH endpoints, dependencies, binaries, and documents, and exports CycloneDX CBOM + HTML/Markdown reports.

## Global Constraints

- **Go only.** All implementation code is in Go. Upstream code that is not in Go is wrapped via CLI invocation, not forked.
- **Fork-and-adapt for Go upstream.** Projects written in Go (or with substantial Go components) are forked into `third_party/` and adapted. Non-Go upstream is consumed as a subprocess dependency, documented in the module's README.
- **Module registry.** Every scanning module implements a single interface (`pkg/scanner.Module`) so the orchestrator can discover and dispatch work uniformly.
- **Internal data model.** Findings flow through the canonical types in `pkg/model/model.go` (`Finding`, `Asset`, `QuantumRisk`, `Recommendation`, `CBOMItem`). No module returns ad-hoc JSON.
- **CLI surface.** The root command is `pqcscan`. Subcommands: `scan`, `report`, `cbom`, `version`. Flags: `--target`, `--modules`, `--format`, `--output`, `--policy`.
- **Policy config.** A YAML file (default `.pqcscan.yaml`) defines module enablement, risk thresholds, and upstream tool paths. Schema in `pkg/config`.
- **No network calls at import time.** Modules that shell out to upstream tools do so at scan time, not at compile time.
- **Tests.** Each package gets `*_test.go` with `go test ./...` green before commit. Integration tests that require upstream binaries are gated on a build tag `pqc_upstream` and skipped by default.
- **Licenses.** Every forked upstream directory retains its original LICENSE file. `LICENSE.third-party` is regenerated on each fork commit.
- **Style.** `gofmt` + `golangci-lint` (default linters). No `interface{}` in production code paths.

## Task List

### Task 1: Project skeleton, CLI stub, and module registry

**Goal:** A runnable `pqcscan version` and a `Module` interface that future tasks implement.

- Initialize Go module (`github.com/pqc-assessment/pqcscan`).
- `cmd/pqcscan/main.go` with `cobra` root command + `version` subcommand.
- `pkg/scanner/module.go` defining:

  ```go
  type Module interface {
      Name() string
      TargetKinds() []target.Kind
      Scan(ctx context.Context, cfg config.Module, t target.Target) ([]model.Finding, error)
  }
  ```

- `pkg/scanner/registry.go` with `Register(m Module) error`, `Get(name string) (Module, error)`, `List() []Module`.
- `pkg/target/target.go` defining `Kind` enum (`Host`, `Repo`, `Filesystem`, `Document`) and `Target` struct.
- `pkg/model/model.go` with the canonical types (`Finding`, `Asset`, `QuantumRisk`, `Recommendation`, `CBOMItem`).
- `pkg/config/config.go` with `Config` and `Module` structs, YAML loading via `gopkg.in/yaml.v3`.
- Empty `third_party/` and `internal/` directories committed with `.gitkeep`.
- Tests: `TestVersionCLI`, `TestRegisterDuplicatePanics`, `TestLoadConfigYAML`.

**Upstream references:** PQCAnalyzer (CLI layout), Mini PQC Scanner (module categories).

**Decisions locked:** Go 1.22, cobra for CLI, yaml.v3 for config, test `registry` in-process (no subprocess).

---

### Task 2: Filesystem traversal + certificate discovery

**Goal:** A module that walks a filesystem tree, finds TLS certs/keys and config files, and emits `CertificateFinding`s.

- `pkg/modules/fsfsmod.go` implementing `Module`.
- Recursive walk using `filepath.WalkDir`, filtered by a configurable allowlist of extensions (`.pem`, `.crt`, `.key`, `.cnf`, `.conf`, `.yaml`, `.yml`, `.json`, `.env`).
- Parse X.509 certs with `crypto/x509` and extract: subject, issuer, validity, signature algorithm, key algorithm, key size.
- Map signature/key algorithms to `model.QuantumRisk` (e.g., RSA < 2048 → Critical, ECDSA P-256 → High, ML-KEM → Low).
- Skip non-readable files gracefully; record skip counts in a `ScanMetrics` struct on the finding.
- Tests: fixtures in `testdata/fs/` with expired/weak/strong certs; `TestFSWalkFindsCerts`, `TestFSParseQuantumRiskMapping`, `TestFSGrantsUnreadableFiles`.

**Upstream references:** TLS Analyzer cert parsing logic, CryptoScan file traversal patterns.

**Depends on:** Task 1 (model, module interface, config).

---

### Task 3: TLS/SSL network analysis module

**Goal:** A module that connects to a `host:port`, captures the TLS handshake, and emits `TLSConfigFinding`s.

- `pkg/modules/tls/tlsmod.go` implementing `Module`.
- Use `crypto/tls` with `InsecureSkipVerify` configurable; capture `tls.ConnectionState` (cipher suite, protocol version, peer certificates).
- Classify protocol version: SSLv3/TLS1.0/TLS1.1 → Critical, TLS1.2 with weak cipher → High, TLS1.3 → Low.
- Classify cipher suites: export/RC4/DES → Critical, CBC without AEAD → High, AEAD → Low.
- Reuse cert parsing + quantum risk mapping from Task 2 (extract shared code into `pkg/cryptoutil`).
- Tests: `httptest.NewTLSServer` with various TLS configs; `TestTLSClassifyProtocol`, `TestTLSClassifyCipher`, `TestTLSCertChainFinding`.

**Upstream references:** TLS Analyzer, PQC-LEO handshake benchmarks (subprocess).

**Depends on:** Task 1, Task 2 (shared cryptoutil helpers).

---

### Task 4: SSH analysis module

**Goal:** A module that connects to an SSH server, captures the banner and negotiated algorithms, and emits `SSHFinding`s.

- `pkg/modules/ssh/sshmod.go` implementing `Module`.
- Use `golang.org/x/crypto/ssh` as a client (no auth required — stop after banner + KEX).
- Parse server banner (e.g., `SSH-2.0-OpenSSH_9.1`).
- Perform a KEXINIT exchange to learn supported host key algorithms, KEX algorithms, ciphers, MACs.
- Map algorithms to `model.QuantumRisk`: `diffie-hellman-group14-sha1` → High, `curve25519-sha256` → Low, `sntrup761x25519-sha512` → Low (PQC).
- Tests: mock SSH server using `httptest`-style pattern with `ssh.NewServerConn`; `TestSSHParseBanner`, `TestSSHClassifyKEX`.

**Upstream references:** Mini PQC Scanner SSH module, pqcscan SSH scanner.

**Depends on:** Task 1.

---

### Task 5: Source code analysis module

**Goal:** A module that scans source files for quantum-vulnerable crypto usage.

- `pkg/modules/source/srcmod.go` implementing `Module`.
- Rule-based scan over source files (`.go`, `.py`, `.java`, `.js`, `.ts`, `.c`, `.cpp`, `.h`) using regex + tree-sitter grammars (via `github.com/smacker/go-tree-sitter`).
- Patterns to detect: `crypto/rsa`, `crypto/ecdsa`, `crypto/elliptic`, `java.security.Signature`, `crypto.createSign`, `node-forge`, `OpenSSL_add_all_algorithms`, etc.
- Each hit becomes a `model.Finding` with file:line, matched pattern, algorithm tag (`classical`, `hybrid`, `pqc`), and a replacement recommendation.
- Custom rules loaded from the YAML config (`policy.rules` section).
- Tests: `testdata/src/` fixtures in 3–4 languages; `TestSourceDetectsRSA`, `TestSourceDetectsPQC`, `TestSourceCustomRules`.

**Upstream references:** CryptoScan, pqaudit rule sets.

**Depends on:** Task 1.

---

### Task 6: Dependency analysis module

**Goal:** A module that scans dependency manifests and emits `DependencyFinding`s.

- `pkg/modules/deps/depsmod.go` implementing `Module.
- Parse manifests: `go.sum`, `package-lock.json`, `requirements.txt`, `pom.xml`, `Gemfile.lock`, `Cargo.lock`.
- For each dependency, check against a built-in catalog of crypto libraries (`pkg/crypto/catalog.go`) mapping library → PQC readiness (`unknown`, `classical-only`, `hybrid`, `pqc-native`).
- The catalog is a generated Go map seeded from upstream survey data; regenerated via a `go:generate` script.
- Tests: `testdata/deps/` fixtures; `TestDepsGoSum`, `TestDepsNpmLock`, `TestDepsCatalogMapping`.

**Upstream references:** CryptoDeps output format, PQC-LEO library survey.

**Depends on:** Task 1.

---

### Task 7: Binary analysis module

**Goal:** A module that inspects compiled binaries for linked crypto libraries.

- `pkg/modules/binary/binmod.go` implementing `Module`.
- For ELF/Mach-O/PE binaries, extract imported symbols and dynamic libraries using `debug/elf`, `debug/macho`, `debug/pe`.
- Match symbols against `pkg/crypto/catalog.go` (reuse from Task 6).
- For Go binaries specifically, also parse the Go symbol table.
- Heuristic: if no crypto symbols found, emit a `Finding` with `Risk=Unknown` and a recommendation for manual review.
- Tests: `testdata/bin/` with a small ELF fixture; `TestBinELF`, `TestBinMachO`, `TestBinUnknownFormat`.

**Upstream references:** CryptoDeps binary heuristics.

**Depends on:** Task 1, Task 6 (catalog).

---

### Task 8: Document analysis module

**Goal:** A module that scans documents (PDF, Markdown, plain text) for crypto references.

- `pkg/modules/doc/docmod.go` implementing `Module.
- Extract text: `.md`/`.txt` directly; `.pdf` via `github.com/ledongthuc/pdf` (pure-Go).
- Apply rule-based patterns (regex for algorithm names, key lengths, protocol references) similar to Task 5 but tuned for prose.
- Each hit becomes a `model.DocumentFinding` with surrounding context (snippet).
- Tests: `testdata/doc/` with sample PDF and Markdown; `TestDocMarkdown`, `TestDocPDF`, `TestDocSnippetContext`.

**Upstream references:** pqaudit text scanning, CryptoScan config patterns.

**Depends on:** Task 1.

---

### Task 9: Orchestrator + scan command

**Goal:** Wire modules into the `pqcscan scan` command.

- `cmd/pqcscan/scan.go` implementing the `scan` subcommand.
- Load config, resolve target kind, dispatch to selected modules via `registry`.
- Aggregate `[]model.Finding` from each module into a `model.ScanResult`.
- Print summary to stdout; write JSON to `--output` if supplied.
- Handle module timeouts via `context.WithTimeout` (default 30s per module).
- Tests: `TestScanCommandDispatch`, `TestScanTimeout`, `TestScanResultJSON`.

**Upstream references:** PQCAnalyzer orchestration flow.

**Depends on:** Tasks 1–8 (all modules).

---

### Task 10: Assessment engine + scoring

**Goal:** Convert findings into a maturity score and compliance mapping.

- `pkg/assess/assess.go` with `Assess(result model.ScanResult) model.Assessment`.
- Scoring: per-dimension (governance, tooling, people, roadmap) adapted from QRAMM, computed from finding counts by risk level.
- Compliance mapping: NIST SP 800-208, FIPS 203/204/205, CNSA 2.0 — each mapped to a set of required algorithm transitions.
- `pkg/assess/qramm.go` with the QRAMM questionnaire structure (used by the report generator).
- Tests: `testdata/scenarios/` with pre-built `ScanResult`s; `TestAssessCriticalFinding`, `TestAssessQRAMMScore`, `TestComplianceMapping`.

**Upstream references:** QRAMM assessment toolkit.

**Depends on:** Task 9 (ScanResult).

---

### Task 11: CBOM export module

**Goal:** Emit a CycloneDX CBOM from an `Assessment`.

- `pkg/cbom/cbom.go` producing CycloneDX JSON 1.6 / XML 1.6 via `github.com/CycloneDX/cyclonedx-go`.
- Map `model.CBOMItem`s to `cyclonedx.Component` with `crypto-properties` extension.
- `cmd/pqcscan/cbom.go` subcommand: reads a ScanResult JSON from `--input`, writes CBOM to `--output`.
- Validate output against the CycloneDX schema (embed the XSD, validate in a test).
- Tests: `TestCBOMRoundTrip`, `TestCBOMCryptoExtension`, `TestCBOMCLI`.

**Upstream references:** CryptoScan CBOM output, PQSee CBOM model.

**Depends on:** Task 10 (Assessment).

---

### Task 12: Report generator

**Goal:** Produce HTML/Markdown reports from an `Assessment`.

- `pkg/report/report.go` with `GenerateHTML(w io.Writer, a model.Assessment) error` and `GenerateMarkdown(...)`.
- HTML: embedded template with summary score, per-module findings table, CBOM link, compliance section.
- Markdown: same content in GitHub-flavored Markdown.
- `cmd/pqcscan/report.go` subcommand.
- Tests: `TestReportHTMLSmoke`, `TestReportMarkdownSmoke`, `TestReportContainsFindings`.

**Upstream references:** TLS Analyzer HTML reports, PQCAnalyzer migration roadmap format.

**Depends on:** Task 10.

---

### Task 13: Integration, Makefile, CI, README

**Goal:** Polish, build/release wiring, and end-to-end smoke test.

- `Makefile` with targets: `build`, `test`, `lint`, `generate`, `clean`.
- `.github/workflows/ci.yml` running `go test ./...` and `golangci-lint`.
- `README.md` with installation, usage, module table, architecture diagram (ASCII).
- `LICENSE` (Apache 2.0) + `LICENSE.third-party`.
- End-to-end test: `pqcscan scan --target testdata/ --modules fs,tls,source` produces a non-empty JSON result.
- Tests: `TestEndToEnd` (build binary, run against fixtures).

**Upstream references:** All upstream READMEs for style.

**Depends on:** Tasks 1–12.

## Pre-flight checks

- No task contradicts another; all module interfaces are defined in Task 1 before other tasks implement them.
- The brief's "4.2 File System & Certificate Analysis" and "4.5 Network & TLS Analysis" are consolidated into Tasks 2 and 3 with shared `cryptoutil` helpers — no duplication.
- The brief's "4.9 Module Validation" and "4.11 Assessment Instrument Integration" are folded into Task 10 (assessment engine) and Task 13 (CI) — they describe concerns, not separate deliverables.
- Every task has explicit tests, dependencies, and upstream references.
