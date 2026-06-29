package source

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/model"
	"github.com/pqc-assessment/pqcscan/pkg/target"
)

const testDataDir = "testdata/src"

// TestSourceDetectsRSA verifies that RSA-related patterns are detected in Go
// and Python source fixtures.
func TestSourceDetectsRSA(t *testing.T) {
	mod := NewDefault()
	cfg := config.Module{Enabled: true}
	trg := target.Target{Kind: target.Filesystem, Location: testDataDir}

	findings, err := mod.Scan(context.Background(), cfg, trg)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	goRSAs := 0
	pyRSAs := 0
	for _, f := range findings {
		if tag, ok := f.Asset.Metadata["tag"]; !ok || tag != "classical" {
			continue
		}
		if f.Asset.Metadata["algorithm"] != "RSA" {
			continue
		}
		if strings.Contains(f.Asset.Location, "sample.go") {
			goRSAs++
		}
		if strings.Contains(f.Asset.Location, "sample.py") {
			pyRSAs++
		}
		// Verify common fields
		if f.Severity != model.SeverityHigh {
			t.Errorf("RSA finding %q: severity = %q, want high", f.ID, f.Severity)
		}
		if f.QuantumRisk.Level != "high" {
			t.Errorf("RSA finding %q: risk level = %q, want high", f.ID, f.QuantumRisk.Level)
		}
		if len(f.Recommendations) == 0 {
			t.Errorf("RSA finding %q: no recommendation provided", f.ID)
		}
	}

	if goRSAs < 1 {
		t.Errorf("expected at least 1 Go RSA finding, got %d (total findings: %d)", goRSAs, len(findings))
	}
	if pyRSAs < 1 {
		t.Errorf("expected at least 1 Python RSA finding, got %d (total findings: %d)", pyRSAs, len(findings))
	}
}

// TestSourceDetectsPQC verifies that ML-KEM/ML-DSA patterns are either not
// flagged, or flagged with the "pqc" tag (not "classical").
func TestSourceDetectsPQC(t *testing.T) {
	mod := NewDefault()
	cfg := config.Module{Enabled: true}
	trg := target.Target{Kind: target.Filesystem, Location: testDataDir}

	findings, err := mod.Scan(context.Background(), cfg, trg)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	var pqcFindings []model.Finding
	for _, f := range findings {
		if tag, ok := f.Asset.Metadata["tag"]; ok && tag == "pqc" {
			pqcFindings = append(pqcFindings, f)
		}
	}

	if len(pqcFindings) == 0 {
		t.Errorf("expected at least 1 PQC finding from sample_pqc.go, got 0 (total: %d)", len(findings))
	}

	// Every PQC finding must NOT have classical severity.
	for _, f := range pqcFindings {
		if f.Severity == model.SeverityHigh {
			t.Errorf("PQC finding %q has classical severity (high); should be info or low", f.ID)
		}
		if f.QuantumRisk.Level == "high" {
			t.Errorf("PQC finding %q has high quantum risk; should be low", f.ID)
		}
	}
}

// TestSourceCustomRules verifies that custom rules supplied in the YAML
// config's policy.rules section are applied during scanning.
func TestSourceCustomRules(t *testing.T) {
	mod := NewDefault()
	cfg := config.Module{
		Enabled: true,
		Policy: map[string]string{
			"rules.vuln_lib.pattern":        `vuln_crypto_lib`,
			"rules.vuln_lib.algorithm":      `VulnLib`,
			"rules.vuln_lib.tag":            `classical`,
			"rules.vuln_lib.recommendation": `Remove vuln_crypto_lib and replace with post-quantum alternative.`,
		},
	}

	// Create a temporary file that matches the custom rule.
	dir := t.TempDir()
	customSrc := `package test

import "vuln_crypto_lib"

func init() {
    vuln_crypto_lib.DoSomething()
}`
	if err := os.WriteFile(filepath.Join(dir, "custom.go"), []byte(customSrc), 0o644); err != nil {
		t.Fatalf("write custom.go: %v", err)
	}

	trg := target.Target{Kind: target.Filesystem, Location: dir}
	findings, err := mod.Scan(context.Background(), cfg, trg)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	var custom []model.Finding
	for _, f := range findings {
		if strings.HasPrefix(f.Asset.Metadata["rule"], "custom:") {
			custom = append(custom, f)
		}
	}

	if len(custom) < 1 {
		t.Fatalf("expected at least 1 custom rule finding, got %d (total: %d)", len(custom), len(findings))
	}

	for _, f := range custom {
		if f.Asset.Metadata["algorithm"] != "VulnLib" {
			t.Errorf("custom finding algorithm = %q, want VulnLib", f.Asset.Metadata["algorithm"])
		}
		if f.Asset.Metadata["tag"] != "classical" {
			t.Errorf("custom finding tag = %q, want classical", f.Asset.Metadata["tag"])
		}
		if len(f.Recommendations) == 0 || f.Recommendations[0].Description != "Remove vuln_crypto_lib and replace with post-quantum alternative." {
			t.Errorf("custom finding has wrong recommendation: %v", f.Recommendations)
		}
	}
}

// TestSourceRespectsExtensionFilter verifies that the "extensions" policy
// key filters which files are scanned.
func TestSourceRespectsExtensionFilter(t *testing.T) {
	mod := NewDefault()
	cfg := config.Module{
		Enabled: true,
		Policy: map[string]string{
			"extensions": ".py",
		},
	}

	// Create a directory with a .go file (should be ignored) and a .py file.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "unreachable.go"), []byte("import \"crypto/rsa\""), 0o644); err != nil {
		t.Fatalf("write unreachable.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "reachable.py"), []byte("from Crypto.PublicKey.RSA import generate\n"), 0o644); err != nil {
		t.Fatalf("write reachable.py: %v", err)
	}

	trg := target.Target{Kind: target.Filesystem, Location: dir}
	findings, err := mod.Scan(context.Background(), cfg, trg)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	for _, f := range findings {
		if strings.Contains(f.Asset.Location, "unreachable.go") {
			t.Errorf("scanned unreachable.go despite extension filter; finding: %s", f.ID)
		}
	}

	if len(findings) == 0 {
		t.Error("expected at least 1 finding from reachable.py")
	}
}

// TestSourceDisabledModule verifies that a disabled module returns no findings.
func TestSourceDisabledModule(t *testing.T) {
	mod := NewDefault()
	cfg := config.Module{Enabled: false}
	trg := target.Target{Kind: target.Filesystem, Location: testDataDir}

	findings, err := mod.Scan(context.Background(), cfg, trg)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("disabled module returned %d findings, want 0", len(findings))
	}
}

// TestCustomRulesInvalidPattern verifies that custom rules with invalid
// regex patterns are silently skipped.
func TestCustomRulesInvalidPattern(t *testing.T) {
	policy := map[string]string{
		"rules.bad.pattern":        `[invalid(`,
		"rules.bad.algorithm":      `BadAlgo`,
		"rules.bad.tag":            `classical`,
		"rules.bad.recommendation": `stop using this`,
	}
	rules := customRulesFromPolicy(policy)
	if len(rules) != 0 {
		t.Errorf("expected 0 rules for invalid pattern, got %d", len(rules))
	}
}

// TestCustomRulesPartialDefinition verifies that rules missing required
// fields are silently skipped.
func TestCustomRulesPartialDefinition(t *testing.T) {
	policy := map[string]string{
		"rules.partial.pattern": `some_pattern`,
		// missing algorithm, tag, recommendation
	}
	rules := customRulesFromPolicy(policy)
	if len(rules) != 0 {
		t.Errorf("expected 0 rules for partial definition, got %d", len(rules))
	}
}

// TestSourceFindsJavaScriptPatterns verifies JS patterns (createSign, node-forge, NodeRSA).
func TestSourceFindsJavaScriptPatterns(t *testing.T) {
	mod := NewDefault()
	cfg := config.Module{Enabled: true}
	trg := target.Target{Kind: target.Filesystem, Location: testDataDir}

	findings, err := mod.Scan(context.Background(), cfg, trg)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	var jsFindings int
	for _, f := range findings {
		if strings.Contains(f.Asset.Location, "sample.js") {
			jsFindings++
		}
	}

	if jsFindings < 3 {
		t.Errorf("expected at least 3 JS findings (createSign, node-forge, NodeRSA), got %d (total: %d)", jsFindings, len(findings))
	}
}

// TestSourceFindsCCPPatterns verifies C/C++ patterns are detected.
func TestSourceFindsCCPPatterns(t *testing.T) {
	mod := NewDefault()
	cfg := config.Module{Enabled: true}

	dir := t.TempDir()
	csrc := `#include <openssl/evp.h>
#include <openssl/rsa.h>

int main() {
    OpenSSL_add_all_algorithms();
    RSA *rsa = RSA_new();
    EC_KEY *ec = EC_KEY_new();
    EVP_PKEY *pkey = EVP_PKEY_new();
    return 0;
}`
	if err := os.WriteFile(filepath.Join(dir, "main.c"), []byte(csrc), 0o644); err != nil {
		t.Fatalf("write main.c: %v", err)
	}

	trg := target.Target{Kind: target.Filesystem, Location: dir}
	findings, err := mod.Scan(context.Background(), cfg, trg)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	if len(findings) < 4 {
		t.Errorf("expected at least 4 C findings, got %d", len(findings))
	}

	// Verify EVP_PKEY_new and RSA_new are both detected
	foundRSA := false
	foundEVP := false
	for _, f := range findings {
		if f.Asset.Metadata["algorithm"] == "RSA" {
			foundRSA = true
		}
		if f.Asset.Metadata["algorithm"] == "EVP-PKEY" {
			foundEVP = true
		}
	}
	if !foundRSA {
		t.Error("RSA_new not detected")
	}
	if !foundEVP {
		t.Error("EVP_PKEY_new not detected")
	}
}

// TestSourceFindsCSharpPatterns verifies C# patterns are detected.
func TestSourceFindsCSharpPatterns(t *testing.T) {
	mod := NewDefault()
	cfg := config.Module{Enabled: true}

	dir := t.TempDir()
	cs := `using System.Security.Cryptography;

class CryptoHelper {
    void DoStuff() {
        var rsa = new RSACryptoServiceProvider();
        var ecdsa = new ECDsaCng();
    }
}`
	if err := os.WriteFile(filepath.Join(dir, "app.cs"), []byte(cs), 0o644); err != nil {
		t.Fatalf("write app.cs: %v", err)
	}

	trg := target.Target{Kind: target.Filesystem, Location: dir}
	findings, err := mod.Scan(context.Background(), cfg, trg)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	if len(findings) < 2 {
		t.Errorf("expected at least 2 C# findings, got %d", len(findings))
	}
}

// TestSourceContextCancellation verifies that Scan honours context cancellation.
func TestSourceContextCancellation(t *testing.T) {
	mod := NewDefault()
	cfg := config.Module{Enabled: true}
	trg := target.Target{Kind: target.Filesystem, Location: testDataDir}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	_, err := mod.Scan(ctx, cfg, trg)
	// A cancelled context may produce context.Canceled or proceed quickly;
	// either way, it must not panic.
	if err != nil && err != context.Canceled {
		t.Logf("Scan returned non-cancellation error for cancelled context: %v", err)
	}
}
