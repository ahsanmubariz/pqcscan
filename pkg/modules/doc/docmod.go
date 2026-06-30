// Package doc implements Module for document analysis. It scans PDF,
// Markdown, and plain text files for cryptographic references using
// rule-based regex patterns and emits a Finding per hit with surrounding
// context.
package doc

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	pdfpkg "github.com/ledongthuc/pdf"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/model"
	"github.com/pqc-assessment/pqcscan/pkg/scanner"
	"github.com/pqc-assessment/pqcscan/pkg/target"
)

// snippetRadius is the number of characters captured on each side of a match
// to produce the surrounding context snippet.
const snippetRadius = 50

// supportedExts is the set of file extensions this module handles.
var supportedExts = map[string]struct{}{
	".md":  {},
	".txt": {},
	".pdf": {},
}

// rule is a single detection rule: a regex pattern paired with metadata that
// is attached to any finding it produces.
type rule struct {
	name           string
	pattern        *regexp.Regexp
	algorithm      string
	tag            string // "classical", "hybrid", or "pqc"
	recommendation string
}

// builtInRules returns the default set of detection rules covering
// algorithm names, key lengths, protocols, and certificate references.
func builtInRules() []rule {
	return []rule{
		// --- Algorithm names ---
		{name: "algo:rsa", pattern: regexp.MustCompile(`RSA(?:-?\d{3,4})?`), algorithm: "RSA", tag: "classical", recommendation: "Replace RSA with ML-KEM (FIPS 203) for key encapsulation, or ML-DSA (FIPS 204) for signatures."},
		{name: "algo:ecdsa", pattern: regexp.MustCompile(`ECDSA`), algorithm: "ECDSA", tag: "classical", recommendation: "Replace ECDSA with ML-DSA (FIPS 204) for digital signatures."},
		{name: "algo:ed25519", pattern: regexp.MustCompile(`Ed25519`), algorithm: "Ed25519", tag: "classical", recommendation: "Ed25519 is classical; consider SLH-DSA (FIPS 205) for post-quantum security if long-term assurance is required."},
		{name: "algo:aes", pattern: regexp.MustCompile(`AES(?:-\d{3})?(?:-\w+)?`), algorithm: "AES", tag: "classical", recommendation: "AES is Grover-vulnerable; prefer AES-256 over AES-128 for post-quantum margin."},
		{name: "algo:sha256", pattern: regexp.MustCompile(`SHA-?256`), algorithm: "SHA-256", tag: "classical", recommendation: "SHA-256 retains 128-bit post-quantum security under Grover's algorithm; acceptable for now."},
		{name: "algo:sha3", pattern: regexp.MustCompile(`SHA-?3`), algorithm: "SHA-3", tag: "classical", recommendation: "SHA-3 is post-quantum secure under Grover's algorithm when output length is >= 256 bits."},
		{name: "algo:mlkem", pattern: regexp.MustCompile(`ML-KEM(?:-\d{3})?`), algorithm: "ML-KEM", tag: "pqc", recommendation: "ML-KEM (FIPS 203) is post-quantum ready. No replacement needed."},
		{name: "algo:mldsa", pattern: regexp.MustCompile(`ML-DSA(?:-\d{3})?`), algorithm: "ML-DSA", tag: "pqc", recommendation: "ML-DSA (FIPS 204) is post-quantum ready. No replacement needed."},
		{name: "algo:slhdsa", pattern: regexp.MustCompile(`SLH-DSA`), algorithm: "SLH-DSA", tag: "pqc", recommendation: "SLH-DSA (FIPS 205) is post-quantum ready. No replacement needed."},
		{name: "algo:ecdh", pattern: regexp.MustCompile(`ECDH`), algorithm: "ECDH", tag: "classical", recommendation: "Replace ECDH with ML-KEM (FIPS 203) for post-quantum key agreement."},
		{name: "algo:dh", pattern: regexp.MustCompile(`Diffie-Hellman`), algorithm: "Diffie-Hellman", tag: "classical", recommendation: "Replace classical Diffie-Hellman with ML-KEM (FIPS 203) for post-quantum key agreement."},
		// --- Key lengths ---
		{name: "keylen", pattern: regexp.MustCompile(`\d{3,4}-bit(?:\s+key)?`), algorithm: "key-length", tag: "classical", recommendation: "Evaluate whether the key length provides adequate post-quantum security. Refer to NIST SP 800-208."},
	}
}

// protocolRules detect protocol references within already-extracted text.
// These are applied as a second pass so we can mark the protocol name as the
// algorithm while keeping the tag as "classical" (the protocol itself may be
// negotiable to PQC in hybrid modes, but the protocol reference alone is a
// finding worth surfacing).
func protocolRules() []rule {
	return []rule{
		{name: "proto:tls12", pattern: regexp.MustCompile(`TLS\s*1\.2`), algorithm: "TLS-1.2", tag: "classical", recommendation: "Phase out TLS 1.2; prefer TLS 1.3 with hybrid key exchange."},
		{name: "proto:tls13", pattern: regexp.MustCompile(`TLS\s*1\.3`), algorithm: "TLS-1.3", tag: "classical", recommendation: "TLS 1.3 supports hybrid key exchange; enable PQC extensions where possible."},
		{name: "proto:ssh", pattern: regexp.MustCompile(`\bSSH\b`), algorithm: "SSH", tag: "classical", recommendation: "Ensure SSH uses post-quantum key exchange (e.g., sntrup761x25519)."},
		{name: "proto:ipsec", pattern: regexp.MustCompile(`IPsec`), algorithm: "IPsec", tag: "classical", recommendation: "Evaluate IPsec configuration for PQC algorithm support."},
		{name: "proto:vpn", pattern: regexp.MustCompile(`VPN`), algorithm: "VPN", tag: "classical", recommendation: "Verify that VPN tunnels negotiate PQC algorithms."},
		{name: "cert:x509", pattern: regexp.MustCompile(`X\.509`), algorithm: "X.509", tag: "classical", recommendation: "Evaluate migrating X.509 certificates to ML-DSA or hybrid signatures."},
		{name: "cert:cert", pattern: regexp.MustCompile(`certificate`), algorithm: "certificate", tag: "classical", recommendation: "Evaluate certificate types for post-quantum readiness."},
		{name: "cert:pubkey", pattern: regexp.MustCompile(`public\s+key`), algorithm: "public-key", tag: "classical", recommendation: "Evaluate key types for post-quantum security."},
		{name: "cert:privkey", pattern: regexp.MustCompile(`private\s+key`), algorithm: "private-key", tag: "classical", recommendation: "Evaluate key storage and algorithm for post-quantum security."},
	}
}

// Module implements scanner.Module for document scanning.
type Module struct {
	name  string
	rules []rule
}

// NewDefault returns a Module with the canonical name "doc" and the built-in
// detection rules. It is the constructor used by the scanner registry at
// startup.
func NewDefault() *Module {
	rules := append(builtInRules(), protocolRules()...)
	return &Module{name: "doc", rules: rules}
}

func (m *Module) Name() string               { return m.name }
func (m *Module) TargetKinds() []target.Kind { return []target.Kind{target.Document} }

// Scan processes the document target t. If t.Location points to a single
// file with a supported extension, it is scanned directly. Otherwise the
// path is treated as a directory and every supported file within it is
// scanned.
func (m *Module) Scan(ctx context.Context, cfg config.Module, t target.Target) ([]model.Finding, error) {
	if !cfg.Enabled {
		return nil, nil
	}

	info, err := os.Stat(t.Location)
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", t.Location, err)
	}

	if !info.IsDir() {
		if !isSupportedExt(t.Location) {
			return nil, nil
		}
		return scanFile(m.name, t.Location, m.rules)
	}

	var findings []model.Finding
	entries, err := os.ReadDir(t.Location)
	if err != nil {
		return nil, fmt.Errorf("read dir %q: %w", t.Location, err)
	}
	for _, entry := range entries {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}
		if entry.IsDir() {
			continue
		}
		path := filepath.Join(t.Location, entry.Name())
		if !isSupportedExt(path) {
			continue
		}
		fileFindings, err := scanFile(m.name, path, m.rules)
		if err != nil {
			continue
		}
		findings = append(findings, fileFindings...)
	}
	return findings, nil
}

// scanFile extracts text from a single file, applies all rules and returns
// the resulting findings.
func scanFile(moduleName, path string, rules []rule) ([]model.Finding, error) {
	text, err := extractText(path)
	if err != nil {
		return nil, err
	}
	return applyRules(moduleName, path, text, rules), nil
}

// extractText reads the file content. For PDF files it uses the ledongthuc/pdf
// library to extract plain text; for Markdown and plain text files it reads
// the file directly.
func extractText(path string) (string, error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".pdf":
		return extractPDFText(path)
	default:
		data, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read %q: %w", path, err)
		}
		return string(data), nil
	}
}

// extractPDFText opens a PDF file and returns its full plain-text content.
func extractPDFText(path string) (string, error) {
	f, r, err := pdfpkg.Open(path)
	if err != nil {
		return "", fmt.Errorf("open pdf %q: %w", path, err)
	}
	defer f.Close()

	reader, err := r.GetPlainText()
	if err != nil {
		return "", fmt.Errorf("extract text from %q: %w", path, err)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return "", fmt.Errorf("read extracted text from %q: %w", path, err)
	}
	return string(data), nil
}

// applyRules runs every rule over the text and produces one Finding per match.
// Text is split on newlines so line numbers can be attached to each finding.
func applyRules(moduleName, path, text string, rules []rule) []model.Finding {
	lines := strings.Split(text, "\n")
	var findings []model.Finding
	seen := make(map[string]struct{})

	for lineNum, line := range lines {
		for _, r := range rules {
			idx := r.pattern.FindStringIndex(line)
			if idx == nil {
				continue
			}
			match := line[idx[0]:idx[1]]
			snippet := snippetAround(line, idx[0], idx[1])

			id := fmt.Sprintf("doc:%s:%s:%d", r.name, filepath.Base(path), lineNum+1)
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}

			findings = append(findings, model.Finding{
				ID:     id,
				Module: moduleName,
				Asset: model.Asset{
					Type:     "document",
					Location: fmt.Sprintf("%s:%d", path, lineNum+1),
					Metadata: map[string]string{
						"rule":      r.name,
						"algorithm": r.algorithm,
						"tag":       r.tag,
						"match":     strings.TrimSpace(match),
						"snippet":   snippet,
					},
				},
				Severity:    severityForTag(r.tag),
				Title:       fmt.Sprintf("%s: %s detected", r.algorithm, filepath.Base(path)),
				Description: fmt.Sprintf("Line %d of %s matches pattern %q for %s.", lineNum+1, path, r.pattern.String(), r.algorithm),
				QuantumRisk: model.QuantumRisk{
					Level:     riskLevelForTag(r.tag),
					Reason:    riskReasonForTag(r.tag, r.algorithm),
					Algorithm: r.algorithm,
				},
				Recommendations: []model.Recommendation{
					{
						Title:       fmt.Sprintf("Review %s usage", r.algorithm),
						Description: r.recommendation,
						Action:      actionForTag(r.tag),
					},
				},
				DiscoveredAt: time.Now().UTC(),
			})
		}
	}
	return findings
}

// snippetAround returns a window of ±snippetRadius characters around the
// match in line[start:end], with ellipsis markers when truncated.
func snippetAround(line string, start, end int) string {
	preStart := start - snippetRadius
	preEllipsis := ""
	if preStart < 0 {
		preStart = 0
	} else {
		preEllipsis = "..."
	}
	postEnd := end + snippetRadius
	postEllipsis := ""
	if postEnd > len(line) {
		postEnd = len(line)
	} else {
		postEllipsis = "..."
	}
	return preEllipsis + line[preStart:postEnd] + postEllipsis
}

// severityForTag maps an algorithm tag to a finding severity.
func severityForTag(tag string) model.Severity {
	switch tag {
	case "pqc":
		return model.SeverityInfo
	case "hybrid":
		return model.SeverityLow
	case "classical":
		return model.SeverityHigh
	default:
		return model.SeverityMedium
	}
}

// riskLevelForTag maps an algorithm tag to a quantum-risk level string.
func riskLevelForTag(tag string) string {
	switch tag {
	case "pqc":
		return "low"
	case "hybrid":
		return "low"
	case "classical":
		return "high"
	default:
		return "unknown"
	}
}

// riskReasonForTag produces a human-readable reason for the quantum-risk level.
func riskReasonForTag(tag, algo string) string {
	switch tag {
	case "pqc":
		return fmt.Sprintf("%s is a post-quantum algorithm and is not vulnerable to Shor's or Grover's algorithm.", algo)
	case "hybrid":
		return fmt.Sprintf("%s is a hybrid construction combining classical and post-quantum security.", algo)
	case "classical":
		return fmt.Sprintf("%s is a classical algorithm vulnerable to quantum attacks (Shor's or Grover's algorithm).", algo)
	default:
		return fmt.Sprintf("Unknown quantum-risk classification for %s.", algo)
	}
}

// actionForTag maps an algorithm tag to a recommendation action.
func actionForTag(tag string) string {
	switch tag {
	case "pqc":
		return "review"
	case "hybrid":
		return "review"
	case "classical":
		return "replace"
	default:
		return "review"
	}
}

// isSupportedExt reports whether the file at path has a supported extension.
func isSupportedExt(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == "" {
		return false
	}
	_, ok := supportedExts[ext]
	return ok
}

func init() {
	scanner.Register(NewDefault())
}
