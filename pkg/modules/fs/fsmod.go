// Package fs implements Module for filesystem traversal and TLS certificate
// discovery. It walks a directory tree, identifies PEM-encoded X.509
// certificates and well-known config files, parses them, and maps their
// cryptographic algorithms to post-quantum QuantumRisk levels.
package fs

import (
	"context"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/cryptoutil"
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
// for an individual unreadable or unparseable file -- those are recorded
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
			f, cerr := m.parseCertificate(path, data)
			if cerr != nil {
				metrics.recordSkip("parse_error")
				return nil
			}
			findings = append(findings, f)
			return nil
		}

		// Config file -- emit a lightweight informational finding.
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
func (m *Module) parseCertificate(path string, data []byte) (model.Finding, error) {
	cert, err := cryptoutil.ParseCertificatePEM(data)
	if err != nil {
		return model.Finding{}, fmt.Errorf("parse cert %s: %w", path, err)
	}

	risk := cryptoutil.QuantumRisk(cert)
	severity := cryptoutil.RiskToSeverity(risk.Level)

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
				"key_algorithm": risk.Algorithm,
				"key_size":      strconv.Itoa(extractKeySize(risk.Algorithm)),
			},
		},
		Severity:    severity,
		Title:       fmt.Sprintf("X.509 certificate: %s", cert.Subject.CommonName),
		Description: fmt.Sprintf("Certificate %s uses %s, signed using %s.", path, risk.Algorithm, cert.SignatureAlgorithm),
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

// extractKeySize parses the numeric key size from the algorithm name
// produced by cryptoutil (e.g. "RSA-2048" -> 2048, "ECDSA-P-256" -> 256).
// Algorithms that do not encode their size in the name (e.g. "Ed25519")
// are handled via explicit mapping.
func extractKeySize(algoName string) int {
	switch algoName {
	case "Ed25519":
		return 256
	case "Ed448":
		return 448
	case "X25519":
		return 256
	case "X448":
		return 448
	}
	parts := strings.Split(algoName, "-")
	if len(parts) >= 2 {
		if n, err := strconv.Atoi(parts[len(parts)-1]); err == nil {
			return n
		}
	}
	return 0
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
