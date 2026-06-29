// Package tls implements Module for TLS/SSL network analysis. It connects
// to a host:port, captures the TLS handshake details (protocol version,
// cipher suite, peer certificates), and emits TLSConfigFinding records
// with post-quantum risk assessments.
package tls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/cryptoutil"
	"github.com/pqc-assessment/pqcscan/pkg/model"
	"github.com/pqc-assessment/pqcscan/pkg/scanner"
	"github.com/pqc-assessment/pqcscan/pkg/target"
)

// Module implements scanner.Module for TLS scanning.
type Module struct {
	name string
}

// NewDefault returns a Module with the canonical name "tls".
func NewDefault() *Module {
	return &Module{name: "tls"}
}

// NewWithName returns a Module with an explicit name. It exists to support
// tests that must register multiple TLS modules without colliding.
func NewWithName(name string) *Module {
	return &Module{name: name}
}

func (m *Module) Name() string               { return m.name }
func (m *Module) TargetKinds() []target.Kind { return []target.Kind{target.Host} }

// Scan connects to the host:port specified by target.Location, performs
// a TLS handshake, and emits findings for the protocol version, cipher
// suite, and certificate chain.
func (m *Module) Scan(ctx context.Context, cfg config.Module, t target.Target) ([]model.Finding, error) {
	if !cfg.Enabled {
		return nil, nil
	}

	host, port, err := net.SplitHostPort(t.Location)
	if err != nil {
		// If no port is specified, assume 443.
		host = t.Location
		port = "443"
	}

	// Determine InsecureSkipVerify from policy.
	insecure := false
	if cfg.Policy != nil {
		if v, ok := cfg.Policy["insecure_skip_verify"]; ok {
			insecure = v == "true" || v == "1"
		}
	}

	tlsConfig := &tls.Config{
		InsecureSkipVerify: insecure,
	}

	addr := net.JoinHostPort(host, port)
	dialer := &net.Dialer{Timeout: 10 * time.Second}

	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	defer rawConn.Close()

	conn := tls.Client(rawConn, tlsConfig)
	handshakeErr := conn.HandshakeContext(ctx)

	// Capture the connection state even if handshake failed
	// (e.g. cert validation error) so we can still report on
	// protocol and cipher.
	state := conn.ConnectionState()

	findings := []model.Finding{}

	// Protocol version finding
	protoFinding := m.protocolFinding(addr, &state)
	findings = append(findings, protoFinding)

	// Cipher suite finding
	cipherFinding := m.cipherFinding(addr, &state)
	findings = append(findings, cipherFinding)

	// Certificate chain findings
	for i, cert := range state.PeerCertificates {
		f := m.certChainFinding(addr, cert, i)
		findings = append(findings, f)
	}

	// If handshake failed for reasons other than cert validation,
	// attach the error as metadata on the first finding so the
	// caller can see why.
	if handshakeErr != nil && len(findings) > 0 {
		if findings[0].Asset.Metadata == nil {
			findings[0].Asset.Metadata = map[string]string{}
		}
		findings[0].Asset.Metadata["handshake_error"] = handshakeErr.Error()
	}

	return findings, nil
}

// protocolFinding creates a Finding for the negotiated TLS protocol
// version.
func (m *Module) protocolFinding(addr string, state *tls.ConnectionState) model.Finding {
	risk := classifyProtocol(state.Version)
	severity := cryptoutil.RiskToSeverity(risk.Level)

	return model.Finding{
		ID:     fmt.Sprintf("%s:tls:protocol:%s", m.name, addr),
		Module: m.name,
		Asset: model.Asset{
			Type:     "host",
			Location: addr,
			Metadata: map[string]string{
				"protocol_version": protocolVersionName(state.Version),
			},
		},
		Severity:    severity,
		Title:       fmt.Sprintf("TLS protocol version: %s", protocolVersionName(state.Version)),
		Description: fmt.Sprintf("Negotiated protocol %s with %s.", protocolVersionName(state.Version), cipherSuiteName(state.CipherSuite)),
		QuantumRisk: risk,
		Recommendations: []model.Recommendation{
			{
				Title:       "Upgrade to TLS 1.3",
				Description: "TLS 1.3 provides the strongest security and best post-quantum posture.",
				Action:      "upgrade",
			},
		},
		DiscoveredAt: time.Now().UTC(),
	}
}

// cipherFinding creates a Finding for the negotiated TLS cipher suite.
func (m *Module) cipherFinding(addr string, state *tls.ConnectionState) model.Finding {
	risk := classifyCipher(state.CipherSuite)
	severity := cryptoutil.RiskToSeverity(risk.Level)

	return model.Finding{
		ID:     fmt.Sprintf("%s:tls:cipher:%s", m.name, addr),
		Module: m.name,
		Asset: model.Asset{
			Type:     "host",
			Location: addr,
			Metadata: map[string]string{
				"cipher_suite":     cipherSuiteName(state.CipherSuite),
				"protocol_version": protocolVersionName(state.Version),
			},
		},
		Severity:    severity,
		Title:       fmt.Sprintf("TLS cipher suite: %s", cipherSuiteName(state.CipherSuite)),
		Description: fmt.Sprintf("Negotiated cipher suite %s.", cipherSuiteName(state.CipherSuite)),
		QuantumRisk: risk,
		Recommendations: []model.Recommendation{
			{
				Title:       "Use AEAD cipher suites",
				Description: "Prefer AEAD cipher suites (e.g. AES-GCM, ChaCha20-Poly1305) for best security.",
				Action:      "upgrade",
			},
		},
		DiscoveredAt: time.Now().UTC(),
	}
}

// certChainFinding creates a Finding for a single peer certificate in
// the TLS chain.
func (m *Module) certChainFinding(addr string, cert *x509.Certificate, index int) model.Finding {
	algo, keySize := cryptoutil.KeyAlgorithm(cert)
	risk := cryptoutil.MapQuantumRisk(cert.SignatureAlgorithm, algo, keySize, cert.NotAfter)
	severity := cryptoutil.RiskToSeverity(risk.Level)

	return model.Finding{
		ID:     fmt.Sprintf("%s:tls:cert:%s:%d", m.name, addr, index),
		Module: m.name,
		Asset: model.Asset{
			Type:     "certificate",
			Location: fmt.Sprintf("%s:%d", addr, index),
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
		Title:       fmt.Sprintf("TLS certificate: %s", cert.Subject.CommonName),
		Description: fmt.Sprintf("Certificate %s uses %s with %d-bit key, signed using %s.", addr, algo, keySize, cert.SignatureAlgorithm),
		QuantumRisk: risk,
		Recommendations: []model.Recommendation{
			{
				Title:       "Plan migration to post-quantum algorithms",
				Description: "This certificate relies on algorithms vulnerable to quantum attacks.",
				Action:      "upgrade",
			},
		},
		DiscoveredAt: time.Now().UTC(),
	}
}

// classifyProtocol returns a QuantumRisk for the given TLS protocol
// version.
//
// Rules:
//   - SSLv3, TLS 1.0, TLS 1.1: Critical (deprecated, known attacks)
//   - TLS 1.2 with weak cipher: High (handled separately via cipher analysis)
//   - TLS 1.2: High (no forward secrecy mandate, but acceptable with strong ciphers)
//   - TLS 1.3: Low (best current protocol)
func classifyProtocol(version uint16) model.QuantumRisk {
	switch version {
	case tls.VersionSSL30:
		return model.QuantumRisk{
			Level:     "critical",
			Reason:    "SSL 3.0 is deprecated and vulnerable to POODLE and other attacks.",
			Algorithm: "SSLv3",
		}
	case tls.VersionTLS10:
		return model.QuantumRisk{
			Level:     "critical",
			Reason:    "TLS 1.0 is deprecated and vulnerable to BEAST and other attacks.",
			Algorithm: "TLS 1.0",
		}
	case tls.VersionTLS11:
		return model.QuantumRisk{
			Level:     "critical",
			Reason:    "TLS 1.1 is deprecated and lacks support for modern cipher suites.",
			Algorithm: "TLS 1.1",
		}
	case tls.VersionTLS12:
		return model.QuantumRisk{
			Level:     "high",
			Reason:    "TLS 1.2 is acceptable but lacks the mandatory forward secrecy and AEAD of TLS 1.3.",
			Algorithm: "TLS 1.2",
		}
	case tls.VersionTLS13:
		return model.QuantumRisk{
			Level:     "low",
			Reason:    "TLS 1.3 provides the strongest current security with mandatory forward secrecy and AEAD.",
			Algorithm: "TLS 1.3",
		}
	default:
		return model.QuantumRisk{
			Level:     "unknown",
			Reason:    fmt.Sprintf("Unknown TLS protocol version 0x%04x.", version),
			Algorithm: "Unknown",
		}
	}
}

// classifyCipher returns a QuantumRisk for the given TLS cipher suite.
//
// Rules:
//   - Export ciphers: Critical
//   - RC4: Critical
//   - DES (including 3DES): Critical
//   - CBC without AEAD: High
//   - AEAD (AES-GCM, ChaCha20-Poly1305): Low
func classifyCipher(cipherSuite uint16) model.QuantumRisk {
	name := cipherSuiteName(cipherSuite)
	upperName := strings.ToUpper(name)

	switch {
	case strings.Contains(upperName, "EXPORT"):
		return model.QuantumRisk{
			Level:     "critical",
			Reason:    fmt.Sprintf("Export-grade cipher suite %s has intentionally weak key sizes.", name),
			Algorithm: name,
		}
	case strings.Contains(upperName, "RC4"):
		return model.QuantumRisk{
			Level:     "critical",
			Reason:    fmt.Sprintf("RC4 cipher suite %s has known statistical biases.", name),
			Algorithm: name,
		}
	case strings.Contains(upperName, "DES") && !strings.Contains(upperName, "3DES"):
		return model.QuantumRisk{
			Level:     "critical",
			Reason:    fmt.Sprintf("DES cipher suite %s has insufficient key size (56 bits).", name),
			Algorithm: name,
		}
	case strings.Contains(upperName, "3DES"):
		return model.QuantumRisk{
			Level:     "critical",
			Reason:    fmt.Sprintf("3DES cipher suite %s has effective security of only 112 bits and is vulnerable to Sweet32.", name),
			Algorithm: name,
		}
	case strings.Contains(upperName, "CBC") && !strings.Contains(upperName, "AEAD"):
		return model.QuantumRisk{
			Level:     "high",
			Reason:    fmt.Sprintf("CBC-mode cipher suite %s lacks built-in authentication and is vulnerable to padding oracle attacks.", name),
			Algorithm: name,
		}
	case strings.Contains(upperName, "GCM"),
		strings.Contains(upperName, "CHACHA20"),
		strings.Contains(upperName, "CCM"),
		strings.Contains(upperName, "AEAD"):
		return model.QuantumRisk{
			Level:     "low",
			Reason:    fmt.Sprintf("AEAD cipher suite %s provides authenticated encryption.", name),
			Algorithm: name,
		}
	default:
		return model.QuantumRisk{
			Level:     "unknown",
			Reason:    fmt.Sprintf("Cipher suite %s has unknown quantum risk profile.", name),
			Algorithm: name,
		}
	}
}

// protocolVersionName returns a human-readable name for a TLS protocol
// version constant.
func protocolVersionName(version uint16) string {
	switch version {
	case tls.VersionSSL30:
		return "SSLv3"
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", version)
	}
}

// cipherSuiteName returns the IANA name for a TLS cipher suite constant.
// It uses the built-in tls package lookup when available, falling back to
// a formatted hex string.
func cipherSuiteName(cipherSuite uint16) string {
	for _, cs := range tls.CipherSuites() {
		if cs.ID == cipherSuite {
			return cs.Name
		}
	}
	for _, cs := range tls.InsecureCipherSuites() {
		if cs.ID == cipherSuite {
			return cs.Name
		}
	}
	return fmt.Sprintf("TLS_CIPHER_0x%04x", cipherSuite)
}

func init() {
	scanner.Register(NewDefault())
}
