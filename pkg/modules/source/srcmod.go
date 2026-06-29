// Package source implements Module for source code analysis. It scans source
// files for quantum-vulnerable cryptographic usage using regex patterns and
// emits a Finding per hit with a replacement recommendation.
//
// NOTE: Tree-sitter was intentionally not adopted for v1 because it requires
// CGO, which complicates cross-platform builds. The regex patterns cover
// the most common crypto API usages. Tree-sitter may be added as an optional
// enhancement in a future iteration.
package source

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/model"
	"github.com/pqc-assessment/pqcscan/pkg/scanner"
	"github.com/pqc-assessment/pqcscan/pkg/target"
)

// AlgorithmTag classifies the post-quantum readiness of a detected algorithm.
type AlgorithmTag string

const (
	TagClassical AlgorithmTag = "classical"
	TagHybrid    AlgorithmTag = "hybrid"
	TagPQC       AlgorithmTag = "pqc"
)

// DefaultExtensions is the allowlist of source file extensions this module
// scans when none is supplied in the policy configuration.
var DefaultExtensions = []string{
	".go", ".py", ".java", ".js", ".ts", ".c", ".cpp", ".h", ".cs",
}

// Rule is a single detection rule: a regex pattern paired with metadata that
// is attached to any finding it produces.
type Rule struct {
	Name           string
	Pattern        *regexp.Regexp
	Algorithm      string
	Tag            AlgorithmTag
	Recommendation string
}

// builtInRules returns the default set of detection rules covering the
// languages and algorithms called out in the task brief.
func builtInRules() []Rule {
	return []Rule{
		// Go standard library
		{
			Name:           "go:crypto/rsa",
			Pattern:        regexp.MustCompile(`crypto/rsa`),
			Algorithm:      "RSA",
			Tag:            TagClassical,
			Recommendation: "Replace crypto/rsa with crypto/mlkem (FIPS 203) for key encapsulation, or use a hybrid key exchange.",
		},
		{
			Name:           "go:crypto/ecdsa",
			Pattern:        regexp.MustCompile(`crypto/ecdsa`),
			Algorithm:      "ECDSA",
			Tag:            TagClassical,
			Recommendation: "Replace crypto/ecdsa with crypto/mldsa (FIPS 204) for digital signatures.",
		},
		{
			Name:           "go:crypto/elliptic",
			Pattern:        regexp.MustCompile(`crypto/elliptic`),
			Algorithm:      "ECDH",
			Tag:            TagClassical,
			Recommendation: "Replace crypto/elliptic with X25519 (for classical) or an ML-KEM hybrid for post-quantum key agreement.",
		},
		{
			Name:           "go:crypto/dsa",
			Pattern:        regexp.MustCompile(`crypto/dsa`),
			Algorithm:      "DSA",
			Tag:            TagClassical,
			Recommendation: "Replace crypto/dsa with crypto/mldsa (FIPS 204) or Ed25519 (crypto/ed25519).",
		},
		// Java
		{
			Name:           "java:Signature",
			Pattern:        regexp.MustCompile(`java\.security\.Signature`),
			Algorithm:      "JavaSignature",
			Tag:            TagClassical,
			Recommendation: "Use ML-DSA (FIPS 204) via the java.security.Signature API with a PQC provider.",
		},
		{
			Name:           "java:KeyPairGenerator.RSA",
			Pattern:        regexp.MustCompile(`KeyPairGenerator\.getInstance\(\s*"RSA"\s*\)`),
			Algorithm:      "RSA",
			Tag:            TagClassical,
			Recommendation: "Use a post-quantum KeyPairGenerator algorithm such as ML-KEM or ML-DSA.",
		},
		{
			Name:           "java:ECGenParameterSpec",
			Pattern:        regexp.MustCompile(`ECGenParameterSpec`),
			Algorithm:      "EC",
			Tag:            TagClassical,
			Recommendation: "Replace ECGenParameterSpec with ML-DSA (FIPS 204) key generation.",
		},
		// Python
		{
			Name:           "py:cryptography.rsa",
			Pattern:        regexp.MustCompile(`cryptography\.hazmat\.primitives\.asymmetric\.rsa`),
			Algorithm:      "RSA",
			Tag:            TagClassical,
			Recommendation: "Use a post-quantum key encapsulation library (e.g. liboqs-python with ML-KEM).",
		},
		{
			Name:           "py:cryptography.ec",
			Pattern:        regexp.MustCompile(`cryptography\.hazmat\.primitives\.asymmetric\.ec`),
			Algorithm:      "ECDH",
			Tag:            TagClassical,
			Recommendation: "Use X25519 for classical ECDH, or an ML-KEM hybrid for post-quantum key agreement.",
		},
		{
			Name:           "py:Crypto.PublicKey.RSA",
			Pattern:        regexp.MustCompile(`Crypto\.PublicKey\.RSA`),
			Algorithm:      "RSA",
			Tag:            TagClassical,
			Recommendation: "Replace PyCryptodome RSA with a post-quantum library (e.g. liboqs-python).",
		},
		// JavaScript
		{
			Name:           "js:crypto.createSign",
			Pattern:        regexp.MustCompile(`crypto\.createSign`),
			Algorithm:      "JS-CreateSign",
			Tag:            TagClassical,
			Recommendation: "Use a post-quantum signature library (e.g. liboqs-node) instead of crypto.createSign.",
		},
		{
			Name:           "js:node-forge",
			Pattern:        regexp.MustCompile(`node-forge`),
			Algorithm:      "NodeForge",
			Tag:            TagClassical,
			Recommendation: "Replace node-forge RSA/ECDSA usage with a post-quantum alternative.",
		},
		{
			Name:           "js:NodeRSA",
			Pattern:        regexp.MustCompile(`new\s+NodeRSA`),
			Algorithm:      "NodeRSA",
			Tag:            TagClassical,
			Recommendation: "Replace NodeRSA with a post-quantum key encapsulation library.",
		},
		// C / C++
		{
			Name:           "c:OpenSSL_add_all_algorithms",
			Pattern:        regexp.MustCompile(`OpenSSL_add_all_algorithms`),
			Algorithm:      "OpenSSL",
			Tag:            TagClassical,
			Recommendation: "Migrate to OpenSSL 3.x provider model and enable the post-quantum provider (e.g. oqs-provider).",
		},
		{
			Name:           "c:RSA_new",
			Pattern:        regexp.MustCompile(`RSA_new`),
			Algorithm:      "RSA",
			Tag:            TagClassical,
			Recommendation: "Replace RSA_new with EVP_PKEY operations using an ML-KEM or ML-DSA PQC provider.",
		},
		{
			Name:           "c:EC_KEY_new",
			Pattern:        regexp.MustCompile(`EC_KEY_new`),
			Algorithm:      "EC",
			Tag:            TagClassical,
			Recommendation: "Replace EC_KEY_new with X25519 (classical) or an ML-KEM hybrid key exchange.",
		},
		{
			Name:           "c:EVP_PKEY_new",
			Pattern:        regexp.MustCompile(`EVP_PKEY_new`),
			Algorithm:      "EVP-PKEY",
			Tag:            TagClassical,
			Recommendation: "Use EVP_PKEY with a post-quantum algorithm (ML-KEM, ML-DSA) via an OpenSSL 3.x provider.",
		},
		// C#
		{
			Name:           "csharp:RSACryptoServiceProvider",
			Pattern:        regexp.MustCompile(`RSACryptoServiceProvider`),
			Algorithm:      "RSA",
			Tag:            TagClassical,
			Recommendation: "Replace RSACryptoServiceProvider with a post-quantum library (e.g. BouncyCastle PQC or liboqs-dotnet).",
		},
		{
			Name:           "csharp:ECDsaCng",
			Pattern:        regexp.MustCompile(`ECDsaCng`),
			Algorithm:      "ECDsa",
			Tag:            TagClassical,
			Recommendation: "Replace ECDsaCng with a post-quantum signature algorithm (ML-DSA via a PQC library).",
		},
		// PQC-positive detection (tagged pqc, not classical)
		{
			Name:           "pqc:mlkem",
			Pattern:        regexp.MustCompile(`crypto/mlkem`),
			Algorithm:      "ML-KEM",
			Tag:            TagPQC,
			Recommendation: "ML-KEM (FIPS 203) is post-quantum ready. No replacement needed.",
		},
		{
			Name:           "pqc:mldsa",
			Pattern:        regexp.MustCompile(`crypto/mldsa`),
			Algorithm:      "ML-DSA",
			Tag:            TagPQC,
			Recommendation: "ML-DSA (FIPS 204) is post-quantum ready. No replacement needed.",
		},
	}
}

// Module implements scanner.Module for source code analysis.
type Module struct {
	name  string
	rules []Rule
}

// NewDefault returns a Module with the canonical name "source" and the
// built-in detection rules. It is the constructor used by the scanner
// registry at startup.
func NewDefault() *Module {
	return &Module{name: "source", rules: builtInRules()}
}

// NewWithRules returns a Module with an explicit name and rule set. It exists
// to support tests that must register multiple source modules without
// colliding.
func NewWithRules(name string, rules []Rule) *Module {
	return &Module{name: name, rules: rules}
}

func (m *Module) Name() string               { return m.name }
func (m *Module) TargetKinds() []target.Kind { return []target.Kind{target.Repo, target.Filesystem} }

// Scan walks the directory at target.Location, reads every source file with
// a recognised extension, and applies each detection rule line-by-line. Each
// hit becomes a model.Finding. Custom rules supplied via cfg.Policy are
// appended to the built-in rules for this scan invocation.
func (m *Module) Scan(ctx context.Context, cfg config.Module, t target.Target) ([]model.Finding, error) {
	if !cfg.Enabled {
		return nil, nil
	}

	exts := extensionsFromPolicy(cfg.Policy)
	extSet := make(map[string]struct{}, len(exts))
	for _, e := range exts {
		extSet[strings.ToLower(e)] = struct{}{}
	}

	rules := m.rules
	if custom := customRulesFromPolicy(cfg.Policy); len(custom) > 0 {
		rules = append(rules, custom...)
	}

	var findings []model.Finding

	walkErr := filepath.WalkDir(t.Location, func(path string, d os.DirEntry, err error) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if err != nil {
			if !d.IsDir() {
				log.Printf("source: skipping unreadable path %s: %v", path, err)
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}

		if !hasAllowedExt(path, extSet) {
			return nil
		}

		data, rerr := os.ReadFile(path)
		if rerr != nil {
			log.Printf("source: could not read file %s: %v", path, rerr)
			return nil
		}

		findings = append(findings, scanFile(m.name, path, data, rules)...)
		return nil
	})

	if walkErr != nil && walkErr != context.Canceled {
		return findings, fmt.Errorf("walk %q: %w", t.Location, walkErr)
	}

	return findings, nil
}

// scanFile applies every rule to the contents of a single file and returns
// one Finding per match, tagged with the line number where the match occurred.
func scanFile(moduleName, path string, data []byte, rules []Rule) []model.Finding {
	lines := strings.Split(string(data), "\n")
	var findings []model.Finding

	for lineNum, line := range lines {
		for _, rule := range rules {
			loc := rule.Pattern.FindStringIndex(line)
			if loc == nil {
				continue
			}
			findings = append(findings, newFinding(moduleName, path, lineNum+1, line, rule, loc[0]))
		}
	}

	return findings
}

// newFinding constructs a fully-populated Finding for a single rule match.
func newFinding(moduleName, path string, lineNum int, lineText string, rule Rule, startIdx int) model.Finding {
	_ = startIdx
	return model.Finding{
		ID:     fmt.Sprintf("src:%s:%s:%s:%d", rule.Name, filepath.Base(path), strings.ReplaceAll(filepath.Base(path), ".", "_"), lineNum),
		Module: moduleName,
		Asset: model.Asset{
			Type:     "source-file",
			Location: fmt.Sprintf("%s:%d", path, lineNum),
			Metadata: map[string]string{
				"rule":      rule.Name,
				"algorithm": rule.Algorithm,
				"tag":       string(rule.Tag),
				"match":     strings.TrimSpace(lineText),
			},
		},
		Severity:    severityForTag(rule.Tag),
		Title:       fmt.Sprintf("%s: %s detected", rule.Name, rule.Algorithm),
		Description: fmt.Sprintf("Line %d of %s matches pattern %q for algorithm %s.", lineNum, path, rule.Pattern.String(), rule.Algorithm),
		QuantumRisk: model.QuantumRisk{
			Level:     riskLevelForTag(rule.Tag),
			Reason:    riskReasonForTag(rule.Tag, rule.Algorithm),
			Algorithm: rule.Algorithm,
		},
		Recommendations: []model.Recommendation{
			{
				Title:       fmt.Sprintf("Replace %s usage", rule.Algorithm),
				Description: rule.Recommendation,
				Action:      actionForTag(rule.Tag),
			},
		},
		DiscoveredAt: time.Now().UTC(),
	}
}

// severityForTag maps an algorithm tag to a finding severity.
func severityForTag(tag AlgorithmTag) model.Severity {
	switch tag {
	case TagPQC:
		return model.SeverityInfo
	case TagHybrid:
		return model.SeverityLow
	case TagClassical:
		return model.SeverityHigh
	default:
		return model.SeverityMedium
	}
}

// riskLevelForTag maps an algorithm tag to a quantum-risk level string.
func riskLevelForTag(tag AlgorithmTag) string {
	switch tag {
	case TagPQC:
		return "low"
	case TagHybrid:
		return "low"
	case TagClassical:
		return "high"
	default:
		return "unknown"
	}
}

// riskReasonForTag produces a human-readable reason for the quantum-risk level.
func riskReasonForTag(tag AlgorithmTag, algo string) string {
	switch tag {
	case TagPQC:
		return fmt.Sprintf("%s is a post-quantum algorithm and is not vulnerable to Shor's or Grover's algorithm.", algo)
	case TagHybrid:
		return fmt.Sprintf("%s is a hybrid construction combining classical and post-quantum security.", algo)
	case TagClassical:
		return fmt.Sprintf("%s is a classical algorithm vulnerable to quantum attacks (Shor's or Grover's algorithm).", algo)
	default:
		return fmt.Sprintf("Unknown quantum-risk classification for %s.", algo)
	}
}

// actionForTag maps an algorithm tag to a recommendation action.
func actionForTag(tag AlgorithmTag) string {
	switch tag {
	case TagPQC:
		return "review"
	case TagHybrid:
		return "review"
	case TagClassical:
		return "replace"
	default:
		return "review"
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

// customRulesFromPolicy parses custom detection rules from the policy map.
// Each rule is expected to be encoded as a set of keys with a common prefix:
//
//	rules.<name>.pattern  — regex pattern (required)
//	rules.<name>.algorithm — algorithm name (required)
//	rules.<name>.tag       — one of "classical", "hybrid", "pqc" (required)
//	rules.<name>.recommendation — replacement text (required)
//
// Rules whose pattern fails to compile are skipped.
func customRulesFromPolicy(policy map[string]string) []Rule {
	if policy == nil {
		return nil
	}

	// Collect rule prefixes (rules.<name>.*) into a per-name map.
	type rawRule struct {
		pattern, algorithm, tag, recommendation string
	}
	byName := map[string]*rawRule{}

	const prefix = "rules."
	for k, v := range policy {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		rest := k[len(prefix):]
		// Split on the first dot after the rule name.
		dot := strings.Index(rest, ".")
		if dot < 0 {
			continue
		}
		name := rest[:dot]
		field := rest[dot+1:]
		r := byName[name]
		if r == nil {
			r = &rawRule{}
			byName[name] = r
		}
		switch field {
		case "pattern":
			r.pattern = v
		case "algorithm":
			r.algorithm = v
		case "tag":
			r.tag = v
		case "recommendation":
			r.recommendation = v
		}
	}

	var rules []Rule
	for name, r := range byName {
		if r.pattern == "" || r.algorithm == "" || r.tag == "" || r.recommendation == "" {
			continue
		}
		re, err := regexp.Compile(r.pattern)
		if err != nil {
			continue
		}
		rules = append(rules, Rule{
			Name:           "custom:" + name,
			Pattern:        re,
			Algorithm:      r.algorithm,
			Tag:            AlgorithmTag(r.tag),
			Recommendation: r.recommendation,
		})
	}
	return rules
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

func init() {
	scanner.Register(NewDefault())
}
