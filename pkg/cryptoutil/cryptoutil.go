// Package cryptoutil provides shared certificate parsing and quantum-risk
// mapping functions used by both the filesystem and TLS modules.
package cryptoutil

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/pqc-assessment/pqcscan/pkg/model"
)

// ParseCertificatePEM decodes the first PEM block of data as an X.509
// certificate and returns it. An error is returned if the data does not
// contain a valid PEM-encoded CERTIFICATE block.
func ParseCertificatePEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("no PEM certificate block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return cert, nil
}

// QuantumRisk evaluates the post-quantum readiness of the given
// certificate. It returns a QuantumRisk with the appropriate level,
// reason, and algorithm name.
func QuantumRisk(cert *x509.Certificate) model.QuantumRisk {
	algo, keySize := KeyAlgorithm(cert)
	return MapQuantumRisk(cert.SignatureAlgorithm, algo, keySize, cert.NotAfter)
}

// RiskFromKeyAlgo returns a QuantumRisk for a key algorithm and size
// without requiring a full certificate. Useful for TLS cipher-suite
// analysis where only the key-exchange algorithm is known.
func RiskFromKeyAlgo(keyAlgo string, keySize int) model.QuantumRisk {
	now := time.Now()
	fakeNotAfter := now.Add(365 * 24 * time.Hour)
	return MapQuantumRisk(x509.UnknownSignatureAlgorithm, keyAlgo, keySize, fakeNotAfter)
}

// KeyAlgorithm returns a human-readable key algorithm name and bit size
// for the certificate's public key.
//
// In Go 1.22 crypto/x509 does not expose concrete public-key types on
// Certificate.PublicKey, so the size is inferred from the signature
// algorithm and the raw SubjectPublicKeyInfo.
func KeyAlgorithm(cert *x509.Certificate) (string, int) {
	switch cert.PublicKeyAlgorithm {
	case x509.RSA:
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
// encoding), it returns ("Unknown", 0) so MapQuantumRisk surfaces an
// unknown risk level instead of silently mislabelling the key.
func inferRSA(cert *x509.Certificate) (string, int) {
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

// MapQuantumRisk maps the combination of signature algorithm, key
// algorithm, key size, and expiry to a QuantumRisk.
//
// Mapping rules:
//   - Expired certificates: Critical (already broken)
//   - RSA < 2048 bits: Critical
//   - RSA 2048-4096 bits: High
//   - ECDSA P-256 (approx 128-bit security): High
//   - ECDSA P-384: Medium
//   - Ed25519: Medium
//   - RSA > 4096: Medium
//   - ML-KEM (hypothetical PQC in cert): Low
//   - Unknown: Unknown
func MapQuantumRisk(sigAlgo x509.SignatureAlgorithm, keyAlgo string, keySize int, notAfter time.Time) model.QuantumRisk {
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
				Reason:    fmt.Sprintf("%s provides >=192-bit classical security; still vulnerable to Shor's algorithm but with higher pre-quantum margin.", keyAlgo),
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

// RiskToSeverity maps a risk level string to a model.Severity.
func RiskToSeverity(level string) model.Severity {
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
