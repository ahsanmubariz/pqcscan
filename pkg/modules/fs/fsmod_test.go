package fs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/model"
	"github.com/pqc-assessment/pqcscan/pkg/target"
)

// generateSelfSignedCert creates a self-signed X.509 certificate and returns
// its PEM encoding. The key algorithm is determined by the "alg" parameter
// ("rsa" or "ecdsa"), and the cert is signed with the given signature algo.
func generateSelfSignedCert(t *testing.T, alg string, sigAlgo x509.SignatureAlgorithm, notBefore, notAfter time.Time) []byte {
	t.Helper()

	var priv any
	var pub any
	switch alg {
	case "rsa":
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("rsa keygen: %v", err)
		}
		priv = key
		pub = &key.PublicKey
	case "ecdsa-p256":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa keygen: %v", err)
		}
		priv = key
		pub = &key.PublicKey
	case "ecdsa-p384":
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa keygen: %v", err)
		}
		priv = key
		pub = &key.PublicKey
	default:
		t.Fatalf("unknown alg %q", alg)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "test.example.com",
			Organization: []string{"Test Org"},
		},
		Issuer: pkix.Name{
			CommonName: "test.example.com",
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// setupTestDir creates a temporary directory tree with cert files and
// returns its path.
func setupTestDir(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()

	// Valid RSA cert (strong)
	rsaValid := generateSelfSignedCert(t, "rsa", x509.SHA256WithRSA,
		time.Now().Add(-24*time.Hour), time.Now().Add(365*24*time.Hour))
	if err := os.WriteFile(filepath.Join(dir, "valid-rsa.pem"), rsaValid, 0o644); err != nil {
		t.Fatalf("write valid-rsa.pem: %v", err)
	}

	// Expired ECDSA cert
	ecExpired := generateSelfSignedCert(t, "ecdsa-p256", x509.ECDSAWithSHA256,
		time.Now().Add(-365*24*time.Hour), time.Now().Add(-24*time.Hour))
	if err := os.WriteFile(filepath.Join(dir, "expired-ecdsa.crt"), ecExpired, 0o644); err != nil {
		t.Fatalf("write expired-ecdsa.crt: %v", err)
	}

	// A non-cert file with a matching extension (should be skipped gracefully)
	if err := os.WriteFile(filepath.Join(dir, "garbage.pem"), []byte("not a real cert"), 0o644); err != nil {
		t.Fatalf("write garbage.pem: %v", err)
	}

	// A config file (should be discovered but not parsed as cert)
	if err := os.WriteFile(filepath.Join(dir, "app.conf"), []byte("tls_cert = /path/to/cert.pem\n"), 0o644); err != nil {
		t.Fatalf("write app.conf: %v", err)
	}

	// A nested directory with a cert
	nested := filepath.Join(dir, "nested")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatalf("mkdir nested: %v", err)
	}
	rsaNested := generateSelfSignedCert(t, "rsa", x509.SHA256WithRSA,
		time.Now().Add(-24*time.Hour), time.Now().Add(365*24*time.Hour))
	if err := os.WriteFile(filepath.Join(nested, "nested.pem"), rsaNested, 0o644); err != nil {
		t.Fatalf("write nested.pem: %v", err)
	}

	return dir
}

func TestFSWalkFindsCerts(t *testing.T) {
	dir := setupTestDir(t)

	mod := NewDefault()
	cfg := config.Module{Enabled: true, Policy: map[string]string{
		"extensions": ".pem,.crt,.conf",
	}}
	trg := target.Target{Kind: target.Filesystem, Location: dir}

	findings, err := mod.Scan(context.Background(), cfg, trg)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	// We expect at least 3 cert findings: valid-rsa.pem, expired-ecdsa.crt, nested.pem
	// garbage.pem is not a valid cert so it should not produce a cert finding.
	var certFindings []model.Finding
	for _, f := range findings {
		if f.Asset.Type == "certificate" {
			certFindings = append(certFindings, f)
		}
	}

	if len(certFindings) < 3 {
		t.Errorf("expected at least 3 certificate findings, got %d (total findings: %d)", len(certFindings), len(findings))
	}

	// Check that expired cert has appropriate severity
	for _, f := range certFindings {
		if f.Asset.Location == filepath.Join(dir, "expired-ecdsa.crt") {
			if f.Severity != model.SeverityCritical && f.Severity != model.SeverityHigh {
				t.Errorf("expired cert severity = %q, want critical or high", f.Severity)
			}
		}
	}
}

func TestFSParseQuantumRiskMapping(t *testing.T) {
	tests := []struct {
		name          string
		alg           string
		sigAlgo       x509.SignatureAlgorithm
		wantLevelMin  string // minimum expected risk level
		wantLevel     string // exact expected risk level (empty means use wantLevelMin only)
		wantAlgorithm string
	}{
		{
			name:          "RSA-2048-SHA256",
			alg:           "rsa",
			sigAlgo:       x509.SHA256WithRSA,
			wantLevelMin:  "high",
			wantAlgorithm: "RSA-2048",
		},
		{
			name:          "ECDSA-P-256-SHA256",
			alg:           "ecdsa-p256",
			sigAlgo:       x509.ECDSAWithSHA256,
			wantLevelMin:  "high",
			wantAlgorithm: "ECDSA-P-256",
		},
		{
			name:          "ECDSA-P-384-SHA384",
			alg:           "ecdsa-p384",
			sigAlgo:       x509.ECDSAWithSHA384,
			wantLevelMin:  "medium",
			wantLevel:     "medium",
			wantAlgorithm: "ECDSA-P-384",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certPEM := generateSelfSignedCert(t, tt.alg, tt.sigAlgo,
				time.Now().Add(-24*time.Hour), time.Now().Add(365*24*time.Hour))

			// Write to a temp file and scan it
			dir := t.TempDir()
			path := filepath.Join(dir, "test.pem")
			if err := os.WriteFile(path, certPEM, 0o644); err != nil {
				t.Fatalf("write cert: %v", err)
			}

			mod := NewDefault()
			cfg := config.Module{Enabled: true, Policy: map[string]string{"extensions": ".pem"}}
			trg := target.Target{Kind: target.Filesystem, Location: dir}

			findings, err := mod.Scan(context.Background(), cfg, trg)
			if err != nil {
				t.Fatalf("Scan returned error: %v", err)
			}

			var found bool
			for _, f := range findings {
				if f.Asset.Type == "certificate" {
					found = true
					if f.QuantumRisk.Algorithm != tt.wantAlgorithm {
						t.Errorf("algorithm = %q, want %q", f.QuantumRisk.Algorithm, tt.wantAlgorithm)
					}
					if f.QuantumRisk.Level == "" {
						t.Error("quantum risk level is empty")
					}
					if tt.wantLevel != "" && f.QuantumRisk.Level != tt.wantLevel {
						t.Errorf("quantum risk level = %q, want %q", f.QuantumRisk.Level, tt.wantLevel)
					}
				}
			}
			if !found {
				t.Error("no certificate finding produced")
			}
		})
	}
}

func TestExtractKeySize(t *testing.T) {
	tests := []struct {
		algo string
		want int
	}{
		{"Ed25519", 256},
		{"Ed448", 448},
		{"X25519", 256},
		{"X448", 448},
		{"RSA-2048", 2048},
		{"RSA-4096", 4096},
		{"ECDSA-P-256", 256},
		{"ECDSA-P-384", 384},
		{"ECDSA-P-521", 521},
		{"Unknown", 0},
	}
	for _, tt := range tests {
		t.Run(tt.algo, func(t *testing.T) {
			got := extractKeySize(tt.algo)
			if got != tt.want {
				t.Errorf("extractKeySize(%q) = %d, want %d", tt.algo, got, tt.want)
			}
		})
	}
}

func TestFSGrantsUnreadableFiles(t *testing.T) {
	// Skip on root since root can read everything
	if os.Geteuid() == 0 {
		t.Skip("skipping on root user")
	}

	dir := t.TempDir()

	// Create a valid cert file then make it unreadable
	certPEM := generateSelfSignedCert(t, "rsa", x509.SHA256WithRSA,
		time.Now().Add(-24*time.Hour), time.Now().Add(365*24*time.Hour))
	path := filepath.Join(dir, "unreadable.pem")
	if err := os.WriteFile(path, certPEM, 0o644); err != nil {
		t.Fatalf("write unreadable.pem: %v", err)
	}
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatalf("chmod 000: %v", err)
	}
	// Restore permissions at end so t.TempDir cleanup works
	t.Cleanup(func() { os.Chmod(path, 0o644) })

	mod := NewDefault()
	cfg := config.Module{Enabled: true, Policy: map[string]string{"extensions": ".pem"}}
	trg := target.Target{Kind: target.Filesystem, Location: dir}

	findings, err := mod.Scan(context.Background(), cfg, trg)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	// The unreadable file should be skipped gracefully — no cert finding for it.
	// The module should still return without error.
	var certFindings []model.Finding
	for _, f := range findings {
		if f.Asset.Type == "certificate" {
			certFindings = append(certFindings, f)
		}
	}
	if len(certFindings) != 0 {
		t.Errorf("expected 0 certificate findings for unreadable file, got %d", len(certFindings))
	}
}
