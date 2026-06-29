package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/model"
	"github.com/pqc-assessment/pqcscan/pkg/target"
)

// generateTLSCert creates a self-signed cert and returns the cert, key
// and PEM-encoded cert for use in httptest servers.
func generateTLSCert(t *testing.T, alg string) (certPEM []byte, keyPEM []byte, cert *x509.Certificate) {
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
	case "ecdsa":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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
			CommonName:   "localhost",
			Organization: []string{"Test Org"},
		},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}

	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	return certPEM, keyPEM, cert
}

func TestTLSClassifyProtocol(t *testing.T) {
	tests := []struct {
		name    string
		version uint16
		wantLvl string
	}{
		{"SSLv3", tls.VersionSSL30, "critical"},
		{"TLS1.0", tls.VersionTLS10, "critical"},
		{"TLS1.1", tls.VersionTLS11, "critical"},
		{"TLS1.2", tls.VersionTLS12, "high"},
		{"TLS1.3", tls.VersionTLS13, "low"},
		{"Unknown", uint16(0x0099), "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyProtocol(tt.version)
			if got.Level != tt.wantLvl {
				t.Errorf("protocol 0x%04x: got level %q, want %q", tt.version, got.Level, tt.wantLvl)
			}
		})
	}
}

func TestTLSClassifyCipher(t *testing.T) {
	tests := []struct {
		name    string
		cipher  uint16
		wantLvl string
	}{
		{"RC4", tls.TLS_RSA_WITH_RC4_128_SHA, "critical"},
		{"3DES", tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, "critical"},
		{"AES-GCM", tls.TLS_AES_128_GCM_SHA256, "low"},
		{"ChaCha20", tls.TLS_CHACHA20_POLY1305_SHA256, "low"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyCipher(tt.cipher)
			if got.Level != tt.wantLvl {
				t.Errorf("cipher 0x%04x: got level %q, want %q", tt.cipher, got.Level, tt.wantLvl)
			}
		})
	}
}

func TestTLSCertChainFinding(t *testing.T) {
	certPEM, keyPEM, _ := generateTLSCert(t, "rsa")

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{
			mustX509KeyPair(t, certPEM, keyPEM),
		},
	}
	server.StartTLS()
	defer server.Close()

	m := NewDefault()
	cfg := config.Module{Enabled: true, Policy: map[string]string{"insecure_skip_verify": "true"}}
	trg := target.Target{Kind: target.Host, Location: server.Listener.Addr().String()}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	findings, err := m.Scan(ctx, cfg, trg)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	// We should have at least 3 findings: protocol, cipher, and at least 1 cert.
	if len(findings) < 3 {
		t.Fatalf("expected at least 3 findings, got %d", len(findings))
	}

	// Check that we have a cert finding
	var certFindings []model.Finding
	for _, f := range findings {
		if f.Asset.Type == "certificate" {
			certFindings = append(certFindings, f)
		}
	}
	if len(certFindings) == 0 {
		t.Fatal("expected at least one certificate finding")
	}

	// The cert finding should reference RSA
	foundRSA := false
	for _, f := range certFindings {
		if strings.Contains(f.QuantumRisk.Algorithm, "RSA") {
			foundRSA = true
			break
		}
	}
	if !foundRSA {
		t.Errorf("expected RSA algorithm in cert findings, got %q", certFindings[0].QuantumRisk.Algorithm)
	}
}

func mustX509KeyPair(t *testing.T, certPEM, keyPEM []byte) tls.Certificate {
	t.Helper()
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load cert: %v", err)
	}
	return cert
}
