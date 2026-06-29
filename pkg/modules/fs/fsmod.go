// Package fs implements Module for filesystem traversal and TLS certificate
// discovery. It walks a directory tree, identifies PEM-encoded X.509
// certificates and well-known config files, parses them, and maps their
// cryptographic algorithms to post-quantum QuantumRisk levels.
package fs

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/model"
	"github.com/pqc-assessment/pqcscan/pkg/scanner"
	"github.com/pqc-assessment/pqcscan/pkg/target"
)

// DefaultExtensions is the allowlist of file extensions this module scans
// when none is supplied in the policy configuration.
var DefaultExtensions = []string{
	".pem", ".crt", ".key", ".cnf", ".conf",
	".yaml", ".yml", ".json", ".env",
}

// ScanMetrics records counts of files skipped during a single Scan
// invocation (e.g. permission errors, unparseable PEM). It is attached
// to findings so callers can understand coverage gaps.
type ScanMetrics struct {
	FilesVisited int            `json:"files_visited" yaml:"files_visited"`
	FilesSkipped int            `json:"files_skipped" yaml:"files_skipped"`
	SkipReasons  map[string]int `json:"skip_reasons,omitempty" yaml:"skip_reasons,omitempty"`
}

func (m *ScanMetrics) recordSkip(reason string) {
	m.FilesSkipped++
	if m.SkipReasons == nil {
		m.SkipReasons = make(map[string]int)
	}
	m.SkipReasons[reason]++
}

// Module implements scanner.Module for filesystem scanning.
type Module struct {
	name string
}

// NewDefault returns a Module with the canonical name "fs". It is the
// constructor used by the scanner registry at startup.
func NewDefault() *Module {
	return &Module{name: "fs"}
}

// NewWithName returns a Module with an explicit name. It exists to support
// tests that must register multiple filesystem modules without colliding.
func NewWithName(name string) *Module {
	return &Module{name: name}
}

func (m *Module) Name() string               { return m.name }
func (m *Module) TargetKinds() []target.Kind { return []target.Kind{target.Filesystem} }

// Scan walks the directory at target.Location and emits a Finding for
// every discovered certificate and config file. It never returns an error
// for an individual unreadable or unparseable file — those are recorded
// in ScanMetrics instead.
func (m *Module) Scan(ctx context.Context, cfg config.Module, t target.Target) ([]model.Finding, error) {
	if !cfg.Enabled {
		return nil, nil
	}

	exts := extensionsFromPolicy(cfg.Policy)
	extSet := make(map[string]struct{}, len(exts))
	for _, e := range exts {
		extSet[strings.ToLower(e)] = struct{}{}
	}

	var metrics ScanMetrics
	var findings []model.Finding

	walkErr := filepath.WalkDir(t.Location, func(path string, d os.DirEntry, err error) error {
		// Honour cancellation.
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if err != nil {
			// Permission denied on the root or a subdirectory.
			metrics.recordSkip("permission")
			if d != nil && !d.IsDir() {
				return nil // skip this entry but keep walking
			}
			return nil
		}

		if d.IsDir() {
			return nil
		}

		metrics.FilesVisited++

		if !hasAllowedExt(path, extSet) {
			return nil
		}

		data, rerr := os.ReadFile(path)
		if rerr != nil {
			metrics.recordSkip("read_error")
			return nil
		}

		if isCertificate(data) {
			f, cerr := m.parseCertificate(path, data, &metrics)
			if cerr != nil {
				metrics.recordSkip("parse_error")
				return nil
			}
			findings = append(findings, f)
			return nil
		}

		// Config file — emit a lightweight informational finding.
		findings = append(findings, model.Finding{
			ID:     fmt.Sprintf("%s:config:%s", m.name, path),
			Module: m.name,
			Asset: model.Asset{
				Type:     "config",
				Location: path,
				Metadata: map[string]string{"size": strconv.Itoa(len(data))},
			},
			Severity:    model.SeverityInfo,
			Title:       "Configuration file containing potential crypto material",
			Description: fmt.Sprintf("Config file %s may reference certificates or keys.", path),
			QuantumRisk: model.QuantumRisk{
				Level:  "unknown",
				Reason: "Configuration files are not directly cryptographic; review referenced material.",
			},
			DiscoveredAt: time.Now().UTC(),
		})
		return nil
	})

	if walkErr != nil && walkErr != context.Canceled {
		return findings, fmt.Errorf("walk %q: %w", t.Location, walkErr)
	}

	// Attach metrics to the first finding as evidence so callers can inspect
	// scan coverage without a separate return value.
	if len(findings) > 0 && findings[0].Asset.Metadata == nil {
		findings[0].Asset.Metadata = map[string]string{}
	}
	if len(findings) > 0 {
		findings[0].Asset.Metadata["scan_files_visited"] = strconv.Itoa(metrics.FilesVisited)
		findings[0].Asset.Metadata["scan_files_skipped"] = strconv.Itoa(metrics.FilesSkipped)
	}

	return findings, nil
}

// parseCertificate decodes the first PEM block of data as an X.509
// certificate and produces a fully-populated Finding.
func (m *Module) parseCertificate(path string, data []byte, metrics *ScanMetrics) (model.Finding, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return model.Finding{}, fmt.Errorf("no PEM certificate block in %s", path)
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return model.Finding{}, fmt.Errorf("parse cert %s: %w", path, err)
	}

	algo, keySize := keyAlgorithm(cert)
	risk := mapQuantumRisk(cert.SignatureAlgorithm, algo, keySize, cert.NotAfter)

	severity := riskToSeverity(risk.Level)

	return model.Finding{
		ID:     fmt.Sprintf("%s:cert:%s", m.name, path),
		Module: m.name,
		Asset: model.Asset{
			Type:     "certificate",
			Location: path,
			Metadata: map[string]string{
				"subject":       cert.Subject.String(),
				"issuer":        cert.Issuer.String(),
				"not_before":    cert.NotBefore.Format(time.RFC3339),
				"not_after":     cert.NotAfter.Format(time.RFC3339),
				"sig_algo":      cert.SignatureAlgorithm.String(),
				"key_algorithm": algo,
				"key_size":      strconv.Itoa(keySize),
			},
		},
		Severity:    severity,
		Title:       fmt.Sprintf("X.509 certificate: %s", cert.Subject.CommonName),
		Description: fmt.Sprintf("Certificate %s uses %s with %d-bit key, signed using %s.", path, algo, keySize, cert.SignatureAlgorithm),
		QuantumRisk: risk,
		Recommendations: []model.Recommendation{
			{
				Title:       "Plan migration to post-quantum algorithms",
				Description: "This certificate relies on algorithms vulnerable to quantum attacks.",
				Action:      "upgrade",
			},
		},
		DiscoveredAt: time.Now().UTC(),
	}, nil
}

// keyAlgorithm returns a human-readable key algorithm name and bit size.
// In Go 1.22 crypto/x509 does not expose concrete public-key types on
// Certificate.PublicKey, so we infer the size from the signature
// algorithm and the raw SubjectPublicKeyInfo.
func keyAlgorithm(cert *x509.Certificate) (string, int) {
	switch cert.PublicKeyAlgorithm {
	case x509.RSA:
		// Go 1.22 does not encode key size in the signature algorithm
		// name. We fall back to a known default and refine via the
		// raw cert's SubjectPublicKeyInfo when possible.
		return inferRSA(cert)
	case x509.ECDSA:
		curveName, bits := ecurveFromSigAlg(cert.SignatureAlgorithm)
		return "ECDSA-" + curveName, bits
	case x509.Ed25519:
		return "Ed25519", 256
	default:
		return "Unknown", 0
	}
}

// inferRSA attempts to recover the RSA key size by re-parsing the raw
// certificate's SubjectPublicKeyInfo. When that fails (e.g. unusual
// encoding), it returns ("Unknown", 0) so mapQuantumRisk surfaces an
// unknown risk level instead of silently mislabelling the key.
func inferRSA(cert *x509.Certificate) (string, int) {
	// cert.RawSubjectPublicKeyInfo holds the DER-encoded SPKI.
	// A minimal re-parse: try parsing as an RSA key via x509.ParsePKCS1PublicKey.
	// Failing that, try a generic PKIX parse. If both fail, signal unknown.
	if pk, err := x509.ParsePKCS1PublicKey(cert.RawSubjectPublicKeyInfo); err == nil {
		return fmt.Sprintf("RSA-%d", pk.Size()*8), pk.Size() * 8
	}
	if pkany, err2 := x509.ParsePKIXPublicKey(cert.RawSubjectPublicKeyInfo); err2 == nil {
		if rsaPub, ok := pkany.(*rsa.PublicKey); ok {
			return fmt.Sprintf("RSA-%d", rsaPub.Size()*8), rsaPub.Size() * 8
		}
	}
	return "Unknown", 0
}

// ecurveFromSigAlg maps a signature algorithm to an ECDSA curve name and
// approximate bit size.
func ecurveFromSigAlg(sigAlgo x509.SignatureAlgorithm) (string, int) {
	switch sigAlgo {
	case x509.ECDSAWithSHA384:
		return "P-384", 384
	case x509.ECDSAWithSHA512:
		return "P-521", 521
	default:
		return "P-256", 256
	}
}

// mapQuantumRisk maps the combination of signature algorithm, key
// algorithm, key size, and expiry to a QuantumRisk.
//
// Mapping rules:
//   - Expired certificates: Critical (already broken)
//   - RSA < 2048 bits: Critical
//   - RSA 2048-4096 bits: High
//   - ECDSA P-256 (≈ 128-bit security): High
//   - ECDSA P-384: Medium
//   - Ed25519: Medium
//   - RSA > 4096: Medium
//   - ML-KEM (hypothetical PQC in cert): Low
//   - Unknown: Unknown
func mapQuantumRisk(sigAlgo x509.SignatureAlgorithm, keyAlgo string, keySize int, notAfter time.Time) model.QuantumRisk {
	now := time.Now()

	if now.After(notAfter) {
		return model.QuantumRisk{
			Level:     "critical",
			Reason:    "Certificate is expired; cryptographic material is no longer valid.",
			Algorithm: keyAlgo,
		}
	}

	switch {
	case strings.HasPrefix(keyAlgo, "RSA"):
		if keySize == 0 {
			return model.QuantumRisk{
				Level:     "unknown",
				Reason:    "RSA key size could not be determined.",
				Algorithm: keyAlgo,
			}
		}
		if keySize < 2048 {
			return model.QuantumRisk{
				Level:     "critical",
				Reason:    fmt.Sprintf("RSA-%d is below the 2048-bit minimum; vulnerable to classical and quantum factoring.", keySize),
				Algorithm: keyAlgo,
			}
		}
		if keySize <= 4096 {
			return model.QuantumRisk{
				Level:     "high",
				Reason:    fmt.Sprintf("RSA-%d provides ~%d-bit classical security; Shor's algorithm renders it broken under a cryptographically-relevant quantum computer.", keySize, keySize/2),
				Algorithm: keyAlgo,
			}
		}
		return model.QuantumRisk{
			Level:     "medium",
			Reason:    fmt.Sprintf("RSA-%d has larger key size but remains vulnerable to quantum attacks.", keySize),
			Algorithm: keyAlgo,
		}

	case strings.HasPrefix(keyAlgo, "ECDSA"):
		if strings.Contains(keyAlgo, "P-384") || strings.Contains(keyAlgo, "P-521") {
			return model.QuantumRisk{
				Level:     "medium",
				Reason:    fmt.Sprintf("%s provides ≥192-bit classical security; still vulnerable to Shor's algorithm but with higher pre-quantum margin.", keyAlgo),
				Algorithm: keyAlgo,
			}
		}
		return model.QuantumRisk{
			Level:     "high",
			Reason:    "ECDSA (P-256) provides 128-bit classical security; Shor's algorithm solves the discrete-log problem in polynomial time on a CRQC.",
			Algorithm: keyAlgo,
		}

	case keyAlgo == "Ed25519":
		return model.QuantumRisk{
			Level:     "medium",
			Reason:    "Ed25519 provides 128-bit security; quantum advantage over ECDSA is similar but with better side-channel resistance.",
			Algorithm: keyAlgo,
		}

	case strings.HasPrefix(keyAlgo, "ML-KEM") || strings.HasPrefix(keyAlgo, "ML-DSA"):
		return model.QuantumRisk{
			Level:       "low",
			Reason:      fmt.Sprintf("%s is a NIST-standardized post-quantum algorithm.", keyAlgo),
			Algorithm:   keyAlgo,
			StandardRef: "NIST FIPS 203",
		}

	default:
		return model.QuantumRisk{
			Level:     "unknown",
			Reason:    fmt.Sprintf("Unknown key algorithm %q; manual review required.", keyAlgo),
			Algorithm: keyAlgo,
		}
	}
}

// riskToSeverity maps a risk level string to a model.Severity.
func riskToSeverity(level string) model.Severity {
	switch level {
	case "critical":
		return model.SeverityCritical
	case "high":
		return model.SeverityHigh
	case "medium":
		return model.SeverityMedium
	case "low":
		return model.SeverityLow
	default:
		return model.SeverityInfo
	}
}

// extensionsFromPolicy reads the "extensions" policy key as a
// comma-separated list; if absent, it returns DefaultExtensions.
func extensionsFromPolicy(policy map[string]string) []string {
	if policy == nil {
		return DefaultExtensions
	}
	raw, ok := policy["extensions"]
	if !ok || raw == "" {
		return DefaultExtensions
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, ".") {
			p = "." + p
		}
		out = append(out, p)
	}
	return out
}

// hasAllowedExt reports whether the file at path has an extension in the set.
func hasAllowedExt(path string, set map[string]struct{}) bool {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == "" {
		return false
	}
	_, ok := set[ext]
	return ok
}

// isCertificate returns true if data begins with a PEM "CERTIFICATE" block.
// This heuristic distinguishes cert PEM from generic config files that also
// carry a .pem extension.
func isCertificate(data []byte) bool {
	block, _ := pem.Decode(data)
	return block != nil && block.Type == "CERTIFICATE"
}

func init() {
	scanner.Register(NewDefault())
}
