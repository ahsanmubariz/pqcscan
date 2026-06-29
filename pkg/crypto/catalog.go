// Package crypto provides a built-in catalog of cryptographic libraries and
// their post-quantum readiness levels. The catalog is a seeded dataset that
// can be regenerated from upstream survey data using the generate_catalog.go
// script (see go:generate directive below).
//
//go:generate go run ../../scripts/generate_catalog.go
package crypto

// PQCReadiness categorises a crypto library's post-quantum readiness.
type PQCReadiness string

const (
	// Unknown means the library is not in the catalog.
	Unknown PQCReadiness = "unknown"
	// ClassicalOnly means the library uses classical algorithms only and
	// has no post-quantum support.
	ClassicalOnly PQCReadiness = "classical-only"
	// Hybrid means the library supports hybrid classical+PQC key exchange
	// or signatures.
	Hybrid PQCReadiness = "hybrid"
	// PQCNative means the library implements natively post-quantum
	// algorithms as first-class citizens.
	PQCNative PQCReadiness = "pqc-native"
)

// CryptoLibrary describes a cryptographic library's PQC posture.
type CryptoLibrary struct {
	Name         string       `json:"name" yaml:"name"`
	PQCReadiness PQCReadiness `json:"pqc_readiness" yaml:"pqc_readiness"`
	Notes        string       `json:"notes" yaml:"notes"`
}

// Catalog maps library lowercase name to its PQC readiness.
//
// The map is a package-level var populated from upstream survey data. To
// regenerate it, run `go generate ./pkg/crypto/...` which invokes
// scripts/generate_catalog.go.
var Catalog = map[string]CryptoLibrary{
	// classical-only: no PQC support
	"openssl": {
		Name:         "OpenSSL (pre-3.x)",
		PQCReadiness: ClassicalOnly,
		Notes:        "OpenSSL versions before 3.x do not include PQC algorithms; upgrade to OpenSSL 3.x with oqs-provider for hybrid PQC.",
	},
	"crypto/rsa": {
		Name:         "crypto/rsa (Go stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Go standard library crypto/rsa implements classical RSA only; no post-quantum signature support.",
	},
	"pycryptodome": {
		Name:         "PyCryptodome",
		PQCReadiness: ClassicalOnly,
		Notes:        "PyCryptodome provides classical cryptographic primitives only; consider liboqs-python for PQC.",
	},
	"bcrypt": {
		Name:         "bcrypt (Go)",
		PQCReadiness: ClassicalOnly,
		Notes:        "bcrypt is a password hashing library based on Blowfish; classical-only, not directly impacted by Grover's algorithm at current work factors.",
	},
	"crypto/sha256": {
		Name:         "crypto/sha256 (Go stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "SHA-256 is a classical hash function; while Grover's algorithm reduces its security margin, it is not directly broken by quantum computers.",
	},
	"golang.org/x/crypto": {
		Name:         "golang.org/x/crypto (Go extended stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Go x/crypto provides classical cryptographic primitives (Ed25519, RSA, ECDH); no PQC support.",
	},
	"golang.org/x/crypto/ssh": {
		Name:         "golang.org/x/crypto/ssh",
		PQCReadiness: ClassicalOnly,
		Notes:        "Go x/crypto/ssh uses classical key exchange algorithms; no PQC key exchange support.",
	},

	// hybrid: supports hybrid classical+PQC via configuration or provider
	"openssl3": {
		Name:         "OpenSSL 3.x (with oqs-provider)",
		PQCReadiness: Hybrid,
		Notes:        "OpenSSL 3.x supports hybrid PQC key exchange (e.g. X25519+Kyber) when used with the oqs-provider.",
	},
	"tink": {
		Name:         "Tink (Google)",
		PQCReadiness: Hybrid,
		Notes:        "Google Tink supports hybrid HPKE and hybrid key exchange combining classical ECDH with PQC KEMs.",
	},
	"boringssl": {
		Name:         "BoringSSL",
		PQCReadiness: Hybrid,
		Notes:        "BoringSSL supports hybrid key agreement (X25519+Kyber) since 2023 as part of Google's PQC experiments.",
	},
	"aws-lc": {
		Name:         "AWS-LC",
		PQCReadiness: Hybrid,
		Notes:        "AWS Libcrypto supports hybrid key exchange (ECDH + Kyber) and Dilithium signatures.",
	},

	// pqc-native: first-class PQC algorithm support
	"liboqs": {
		Name:         "liboqs",
		PQCReadiness: PQCNative,
		Notes:        "Open Quantum Safe library provides native implementations of all NIST PQC finalists: ML-KEM, ML-DSA, SLH-DSA, FN-DSA.",
	},
	"oqs-provider": {
		Name:         "oqs-provider",
		PQCReadiness: PQCNative,
		Notes:        "Open Quantum Safe provider for OpenSSL 3.x, enabling PQC algorithms through the OpenSSL provider interface.",
	},
	"bouncycastle-pqc": {
		Name:         "Bouncy Castle PQC",
		PQCReadiness: PQCNative,
		Notes:        "Bouncy Castle provides a dedicated PQC module with implementations of all NIST post-quantum algorithms.",
	},
	"openssl-kem": {
		Name:         "OpenSSL KEM algorithms",
		PQCReadiness: PQCNative,
		Notes:        "OpenSSL 3.2+ includes ML-KEM (Kyber) and SLH-DSA (SPHINCS+) as built-in algorithms.",
	},
}

// Lookup returns the CryptoLibrary entry for the given name along with a
// boolean indicating whether the name is known. Names are matched in lowercase
// for case-insensitive lookups.
func Lookup(name string) (CryptoLibrary, bool) {
	lower := toLower(name)
	lib, ok := Catalog[lower]
	return lib, ok
}

// toLower is a simple ASCII lowercasing function to avoid importing strings
// in a hot path; sufficient for dependency name matching.
func toLower(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}
