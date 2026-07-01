// Package crypto provides a built-in catalog of cryptographic libraries and
// their post-quantum readiness levels. The catalog is a seeded dataset that
// can be regenerated from upstream survey data using the generate_catalog.go
// script (see go:generate directive below).
//
// The catalog covers:
//   - Classical libraries with no PQC support (ClassicalOnly)
//   - Libraries that support hybrid classical+PQC via configuration or provider
//     (Hybrid)
//   - Libraries with first-class native PQC algorithm implementations
//     (PQCNative)
//
// Data sources: NIST PQC standardization (FIPS 203/204/205), IETF TLS working
// group drafts, and library release notes (OpenSSL 3.2+, BoringSSL, AWS-LC,
// Bouncy Castle 1.78+, Tink, liboqs, Go crypto, Java JDK 21+, Python
// cryptography, Node.js, Rust crypto, etc.).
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
//
// Matching is case-insensitive (via Lookup). Keys should be the common
// package/import name used in dependency manifests (e.g. "openssl", "liboqs",
// "bouncycastle", "pycryptodome").
var Catalog = map[string]CryptoLibrary{
	// ---------------------------------------------------------------------------
	// Classical-only: no PQC support
	// ---------------------------------------------------------------------------

	// OpenSSL 1.1.1 and earlier — EOL, no PQC.
	"openssl": {
		Name:         "OpenSSL (pre-3.x)",
		PQCReadiness: ClassicalOnly,
		Notes:        "OpenSSL 1.1.1 and earlier do not include PQC algorithms. Upgrade to OpenSSL 3.2+ for native ML-KEM/ML-DSA, or use oqs-provider with 3.0+.",
	},
	"libssl": {
		Name:         "libssl (pre-3.x)",
		PQCReadiness: ClassicalOnly,
		Notes:        "libssl is the SSL/TLS library from OpenSSL; versions before 3.x have no PQC support.",
	},
	"libcrypto": {
		Name:         "libcrypto (pre-3.x)",
		PQCReadiness: ClassicalOnly,
		Notes:        "libcrypto is the cryptographic library from OpenSSL; versions before 3.x have no PQC support.",
	},

	// Go standard library crypto packages.
	"crypto/rsa": {
		Name:         "crypto/rsa (Go stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Go standard library crypto/rsa implements classical RSA only. No post-quantum signature support.",
	},
	"crypto/ecdsa": {
		Name:         "crypto/ecdsa (Go stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Go standard library crypto/ecdsa implements classical ECDSA only. No post-quantum signature support.",
	},
	"crypto/elliptic": {
		Name:         "crypto/elliptic (Go stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Go standard library crypto/elliptic provides classical elliptic curves only. No PQC support.",
	},
	"crypto/dsa": {
		Name:         "crypto/dsa (Go stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Go standard library crypto/dsa implements classical DSA only. Deprecated even for classical use.",
	},
	"crypto/ed25519": {
		Name:         "crypto/ed25519 (Go stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Go standard library crypto/ed25519 implements classical Ed25519 signatures. No post-quantum support.",
	},
	"crypto/sha256": {
		Name:         "crypto/sha256 (Go stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "SHA-256 is a classical hash function. Grover's algorithm reduces its collision resistance from 128 to 64 bits, but it is not broken at current security levels.",
	},
	"crypto/sha512": {
		Name:         "crypto/sha512 (Go stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "SHA-512 is a classical hash function with 256-bit post-quantum collision resistance via Grover's bound. Acceptable for most applications.",
	},
	"crypto/aes": {
		Name:         "crypto/aes (Go stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "AES is a classical symmetric cipher. Grover's algorithm reduces AES-128 to 64-bit security; AES-256 retains 128-bit post-quantum security.",
	},
	"crypto/des": {
		Name:         "crypto/des (Go stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "DES is a deprecated classical cipher with only 56-bit key length. Broken classically; not suitable for any use.",
	},
	"golang.org/x/crypto": {
		Name:         "golang.org/x/crypto (Go extended stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Go x/crypto provides classical cryptographic primitives (Ed25519, RSA, ECDH, scrypt, bcrypt). No PQC support.",
	},
	"golang.org/x/crypto/ssh": {
		Name:         "golang.org/x/crypto/ssh",
		PQCReadiness: ClassicalOnly,
		Notes:        "Go x/crypto/ssh uses classical key exchange algorithms (ECDH, DH). No PQC key exchange support.",
	},
	"golang.org/x/crypto/ed25519": {
		Name:         "golang.org/x/crypto/ed25519",
		PQCReadiness: ClassicalOnly,
		Notes:        "Extended Ed25519 implementation. Classical signatures only.",
	},
	"golang.org/x/crypto/chacha20poly1305": {
		Name:         "golang.org/x/crypto/chacha20poly1305",
		PQCReadiness: ClassicalOnly,
		Notes:        "ChaCha20-Poly1305 is a classical AEAD cipher. Retains 256-bit post-quantum security against Grover's algorithm.",
	},
	"golang.org/x/crypto/curve25519": {
		Name:         "golang.org/x/crypto/curve25519",
		PQCReadiness: ClassicalOnly,
		Notes:        "X25519 ECDH key exchange. Classical only; vulnerable to Shor's algorithm.",
	},

	// Python crypto libraries.
	"pycryptodome": {
		Name:         "PyCryptodome",
		PQCReadiness: ClassicalOnly,
		Notes:        "PyCryptodome provides classical cryptographic primitives (RSA, AES, SHA, ECC). No PQC support. Consider liboqs-python or pycryptodome-pqc for PQC.",
	},
	"pycrypto": {
		Name:         "PyCrypto (deprecated)",
		PQCReadiness: ClassicalOnly,
		Notes:        "PyCrypto is deprecated and unmaintained. Classical-only with known vulnerabilities.",
	},
	"cryptography": {
		Name:         "cryptography (Python)",
		PQCReadiness: ClassicalOnly,
		Notes:        "The Python cryptography library provides classical primitives (RSA, ECDSA, AES, X.509). As of 2025, it does not ship PQC algorithms; use the separate liboqs-python package for PQC.",
	},
	"pynacl": {
		Name:         "PyNaCl (Python)",
		PQCReadiness: ClassicalOnly,
		Notes:        "PyNaCl wraps libsodium for classical symmetric crypto, Ed25519, and X25519. No PQC support.",
	},
	"hashlib": {
		Name:         "hashlib (Python stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Python stdlib hash library (SHA-1, SHA-256, SHA-512, etc.). Classical hash functions only.",
	},
	"hmac": {
		Name:         "hmac (Python stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Python stdlib HMAC implementation. Classical only; security depends on underlying hash function.",
	},

	// Java crypto providers.
	"java.security": {
		Name:         "java.security (JDK)",
		PQCReadiness: ClassicalOnly,
		Notes:        "The standard Java security API (pre-JDK 21) provides classical algorithms only. JDK 21+ includes ML-KEM and ML-DSA support.",
	},
	"javax.crypto": {
		Name:         "javax.crypto (JDK)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Java cryptography API for classical symmetric and asymmetric algorithms. No PQC support in pre-JDK 21.",
	},
	"java.security.ec": {
		Name:         "java.security.ec (JDK)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Java ECC implementation. Classical ECDSA/ECDH only.",
	},
	"bcprov": {
		Name:         "Bouncy Castle Provider (classical mode)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Bouncy Castle JCE provider in its classical configuration. Use the separate bouncycastle-pqc module for PQC algorithms.",
	},

	// Node.js / JavaScript crypto.
	"crypto": {
		Name:         "crypto (Node.js built-in)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Node.js built-in crypto module provides classical algorithms (RSA, ECDSA, AES, SHA). No native PQC support as of Node 22.",
	},
	"node-forge": {
		Name:         "node-forge",
		PQCReadiness: ClassicalOnly,
		Notes:        "Node.js pure-JS crypto library. Classical algorithms only (RSA, ECDSA, AES). No PQC support.",
	},
	"libsodium-wrappers": {
		Name:         "libsodium-wrappers (Node.js)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Node.js wrapper for libsodium. Classical symmetric crypto and Ed25519 only.",
	},
	"tweetnacl": {
		Name:         "tweetnacl (JS)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Port of NaCl to JS. Classical symmetric crypto, Ed25519, and X25519 only.",
	},

	// Rust crypto libraries.
	"ring": {
		Name:         "ring (Rust)",
		PQCReadiness: ClassicalOnly,
		Notes:        "ring is a Rust crypto library focused on classical TLS primitives (AES-GCM, ECDH, RSA). No PQC support.",
	},
	"openssl-rs": {
		Name:         "openssl crate (Rust)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Rust bindings to OpenSSL. PQC support depends on the underlying OpenSSL version (3.2+ for native PQC).",
	},
	"rustcrypto": {
		Name:         "RustCrypto (Rust)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Pure-Rust classical crypto implementations (AES, SHA, RSA, ECC). No PQC support in the core crates.",
	},
	"sodiumoxide": {
		Name:         "sodiumoxide (Rust)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Rust wrapper for libsodium. Classical only (symmetric crypto, Ed25519, X25519).",
	},

	// .NET / C# libraries.
	"system.security.cryptography": {
		Name:         "System.Security.Cryptography (.NET)",
		PQCReadiness: ClassicalOnly,
		Notes:        ".NET's built-in cryptography library provides classical algorithms. PQC support is available via BouncyCastle PQC or custom integrations.",
	},
	"rsacng": {
		Name:         "RSACryptoServiceProvider (.NET)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Legacy .NET RSA implementation. Classical only; deprecated in favor of newer APIs.",
	},

	// Generic / common names.
	"libsodium": {
		Name:         "libsodium",
		PQCReadiness: ClassicalOnly,
		Notes:        "libsodium provides classical symmetric crypto (XSalsa20, ChaCha20), Ed25519, X25519, and Argon2. No PQC support.",
	},
	"nacl": {
		Name:         "NaCl (Networking and Cryptography Library)",
		PQCReadiness: ClassicalOnly,
		Notes:        "NaCl provides classical symmetric crypto, Ed25519, and X25519. No PQC support.",
	},
	"botan": {
		Name:         "Botan (C++)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Botan is a C++ crypto library. As of 2024, it has experimental PQC support but not yet production-ready.",
	},
	"cryptlib": {
		Name:         "cryptlib (C++)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Rob Pope's C++ crypto library. Classical algorithms only.",
	},
	"gcrypt": {
		Name:         "libgcrypt (GnuPG)",
		PQCReadiness: ClassicalOnly,
		Notes:        "GNU crypto library. Classical algorithms only; PQC support is planned but not yet implemented.",
	},
	"nss": {
		Name:         "NSS (Network Security Services)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Mozilla's NSS library. Classical algorithms only; PQC support is in development.",
	},

	// C/C++ TLS libraries — classical only.
	"wolfssl": {
		Name:         "wolfSSL (pre-5.7)",
		PQCReadiness: ClassicalOnly,
		Notes:        "wolfSSL pre-5.7 provides classical TLS primitives for embedded/IoT. Upgrade to 5.7+ for native ML-KEM, ML-DSA, and SLH-DSA support.",
	},
	"mbedtls": {
		Name:         "Mbed TLS (ARM)",
		PQCReadiness: ClassicalOnly,
		Notes:        "ARM's lightweight TLS library. Conservative on PQC; developing ML-KEM support but no production PQC as of mid-2026.",
	},
	"gnutls": {
		Name:         "GnuTLS (pre-PQC)",
		PQCReadiness: ClassicalOnly,
		Notes:        "GNU TLS library. Classical algorithms in older versions; newer versions have experimental PQC via leancrypto backend.",
	},
	"libressl": {
		Name:         "LibreSSL",
		PQCReadiness: ClassicalOnly,
		Notes:        "OpenBSD fork of OpenSSL. Lags behind OpenSSL in PQC feature implementation. Classical algorithms only.",
	},
	"bearssl": {
		Name:         "BearSSL",
		PQCReadiness: ClassicalOnly,
		Notes:        "Minimal-footprint TLS library for embedded. No PQC support; focused on classical primitives.",
	},
	"matrixssl": {
		Name:         "MatrixSSL",
		PQCReadiness: ClassicalOnly,
		Notes:        "Embedded TLS library. Classical algorithms only; no PQC support.",
	},
	"nettle": {
		Name:         "Nettle (C)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Low-level C crypto library used by GnuTLS. Classical primitives only; requires external provider for PQC.",
	},
	"crypto++": {
		Name:         "Crypto++ (C++)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Free C++ class library of cryptographic schemes. Classical algorithms; community-driven PQC efforts underway.",
	},

	// Apple platform crypto.
	"commoncrypto": {
		Name:         "CommonCrypto (Apple)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Apple's low-level C crypto library (AES, SHA, RSA). Classical only; use CryptoKit PQC on iOS 18+/macOS 15+ for PQC.",
	},
	"security-framework": {
		Name:         "Security.framework (Apple)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Apple's Security framework for classical TLS, keychain, and certificate operations. Pre-iOS 18 has no PQC.",
	},

	// Additional Go stdlib crypto packages.
	"crypto/tls": {
		Name:         "crypto/tls (Go stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Go standard library TLS implementation. Uses classical key exchange (ECDHE). Go 1.24+ has experimental ML-KEM-768 support behind a flag.",
	},
	"crypto/ecdh": {
		Name:         "crypto/ecdh (Go stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Go standard library ECDH key exchange. Classical only (P-256, P-384, P-521, X25519).",
	},
	"crypto/x509": {
		Name:         "crypto/x509 (Go stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Go standard library X.509 certificate handling. Supports classical signature algorithms only.",
	},
	"crypto/hmac": {
		Name:         "crypto/hmac (Go stdlib)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Go standard library HMAC. Classical MAC based on underlying hash function.",
	},

	// JavaScript / browser crypto.
	"cryptojs": {
		Name:         "CryptoJS",
		PQCReadiness: ClassicalOnly,
		Notes:        "JavaScript library for classical crypto (AES, SHA, HMAC, PBKDF2). No PQC support.",
	},
	"sjcl": {
		Name:         "SJCL (Stanford JS Crypto Library)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Stanford JavaScript Crypto Library. Classical symmetric and ECC only. No PQC.",
	},
	"jsrsasign": {
		Name:         "jsrsasign",
		PQCReadiness: ClassicalOnly,
		Notes:        "JavaScript RSA/ECDSA/X.509 library. End-of-support June 2026. Classical only; no PQC.",
	},
	"webcrypto": {
		Name:         "Web Crypto API",
		PQCReadiness: ClassicalOnly,
		Notes:        "Browser built-in crypto API (W3C). Classical algorithms only (AES, RSA, ECDSA, ECDH). No PQC.",
	},

	// PHP crypto libraries.
	"phpseclib": {
		Name:         "phpseclib (PHP)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Pure PHP crypto library (RSA, AES, SSH). No PQC support.",
	},
	"mcrypt": {
		Name:         "mcrypt (PHP, deprecated)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Deprecated PHP crypto extension. Classical symmetric ciphers only. Abandoned; do not use.",
	},
	"defuse-php": {
		Name:         "defuse/php-encryption",
		PQCReadiness: ClassicalOnly,
		Notes:        "PHP symmetric encryption library using AES-256-CTR + HMAC-SHA256. Classical only; no PQC.",
	},

	// Ruby crypto libraries.
	"ruby-openssl": {
		Name:         "ruby/openssl (Ruby)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Ruby bindings for OpenSSL. PQC support depends on underlying OpenSSL version; typically classical only.",
	},
	"rbnacl": {
		Name:         "rbnacl (Ruby)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Ruby bindings for libsodium. Classical symmetric crypto, Ed25519, and X25519 only.",
	},

	// Swift crypto.
	"swift-crypto": {
		Name:         "swift-crypto (Apple)",
		PQCReadiness: ClassicalOnly,
		Notes:        "Open-source Swift crypto library (CryptoKit-compatible). Classical algorithms only (AES-GCM, SHA-2, P-256, Ed25519).",
	},

	// JOSE / JWT.
	"jose": {
		Name:         "JOSE/JWT libraries",
		PQCReadiness: ClassicalOnly,
		Notes:        "JSON Object Signing and Encryption libraries. Classical RSA/ECDSA/AES. IETF PQC extensions (ML-DSA in JWS) are drafts.",
	},

	// ---------------------------------------------------------------------------
	// Hybrid: supports hybrid classical+PQC via configuration or provider
	// ---------------------------------------------------------------------------

	// OpenSSL 3.x with oqs-provider for hybrid PQC.
	"openssl3": {
		Name:         "OpenSSL 3.x (with oqs-provider)",
		PQCReadiness: Hybrid,
		Notes:        "OpenSSL 3.x supports hybrid PQC key exchange (e.g. X25519+ML-KEM-768) when used with the oqs-provider. Install oqs-provider and configure via openssl.cnf.",
	},
	"openssl3.2": {
		Name:         "OpenSSL 3.2+ (native PQC)",
		PQCReadiness: Hybrid,
		Notes:        "OpenSSL 3.2 adds native ML-KEM (Kyber) and ML-DSA (Dilithium) as built-in algorithms, plus X25519+ML-KEM hybrid groups.",
	},
	"liboqs-openssl": {
		Name:         "liboqs with OpenSSL 3.x provider",
		PQCReadiness: Hybrid,
		Notes:        "liboqs provides an OpenSSL 3.x provider that enables all NIST PQC algorithms (ML-KEM, ML-DSA, SLH-DSA, FN-DSA) through the OpenSSL API.",
	},

	// Google's PQC-enabled libraries.
	"boringssl": {
		Name:         "BoringSSL",
		PQCReadiness: Hybrid,
		Notes:        "BoringSSL supports hybrid key agreement (X25519+Kyber) since 2023 and ML-DSA (Dilithium) signatures. Part of Google's PQC experimentation.",
	},
	"tink": {
		Name:         "Tink (Google)",
		PQCReadiness: Hybrid,
		Notes:        "Google Tink supports hybrid HPKE (ECDH + ML-KEM) and hybrid key exchange. PQC algorithms available via Tink's PQC primitives.",
	},
	"tink-pqc": {
		Name:         "Tink PQC primitives",
		PQCReadiness: Hybrid,
		Notes:        "Tink's dedicated PQC module provides ML-KEM, ML-DSA, and SLH-DSA primitives for hybrid and pure-PQC use cases.",
	},

	// AWS crypto library.
	"aws-lc": {
		Name:         "AWS-LC",
		PQCReadiness: Hybrid,
		Notes:        "AWS Libcrypto (fork of BoringSSL) supports hybrid key exchange (ECDH + ML-KEM-768) and ML-DSA-2/3/5 signatures. Used in AWS services.",
	},
	"awslc": {
		Name:         "awslc (AWS Libcrypto)",
		PQCReadiness: Hybrid,
		Notes:        "AWS-LC supports hybrid ECDH+Kyber key exchange and Dilithium signatures. Production-ready PQC in AWS KMS.",
	},

	// Java with PQC extensions.
	"java-jdk21": {
		Name:         "JDK 21+ (with PQC)",
		PQCReadiness: Hybrid,
		Notes:        "JDK 21 includes ML-KEM (Kyber) and ML-DSA (Dilithium) via the SunJCE provider. JDK 22+ adds SLH-DSA (SPHINCS+).",
	},
	"java-jdk22": {
		Name:         "JDK 22+ (with SLH-DSA)",
		PQCReadiness: Hybrid,
		Notes:        "JDK 22 adds SLH-DSA (SPHINCS+) support alongside ML-KEM and ML-DSA from JDK 21.",
	},

	// Bouncy Castle hybrid mode.
	"bouncycastle": {
		Name:         "Bouncy Castle (hybrid mode)",
		PQCReadiness: Hybrid,
		Notes:        "Bouncy Castle 1.78+ supports hybrid key exchange combining classical ECDH with ML-KEM. Use the bcprov-jdk18on artifact with PQC algorithms.",
	},

	// Go libraries with PQC support.
	"golang.org/x/crypto/mlkem": {
		Name:         "golang.org/x/crypto ML-KEM experiment",
		PQCReadiness: Hybrid,
		Notes:        "Go's x/crypto repository has experimental ML-KEM support in the golang.org/x/crypto/mlkem package. Not yet in the stable stdlib.",
	},
	"circl": {
		Name:         "cloudflare/circl (Go)",
		PQCReadiness: Hybrid,
		Notes:        "Cloudflare's circl library provides experimental PQC implementations including ML-KEM, ML-DSA, and HPKE in Go.",
	},

	// Node.js with PQC.
	"node:crypto-pqc": {
		Name:         "Node.js experimental PQC",
		PQCReadiness: Hybrid,
		Notes:        "Node.js 22+ has experimental PQC support behind flags. The node:crypto module can use OpenSSL 3.2+ PQC if built against it.",
	},

	// Rust with PQC.
	"rustcrypto-pqc": {
		Name:         "RustCrypto PQC crates",
		PQCReadiness: Hybrid,
		Notes:        "The RustCrypto project provides experimental ML-KEM and ML-DSA implementations in separate crates (dilithium, kyber, sphincs).",
	},
	"pqcrypto": {
		Name:         "pqcrypto (Rust)",
		PQCReadiness: Hybrid,
		Notes:        "Rust pqcrypto crate provides pure-Rust PQC implementations. Can be used with rustls for hybrid TLS.",
	},
	"rustls-pqc": {
		Name:         "rustls with PQC signature schemes",
		PQCReadiness: Hybrid,
		Notes:        "rustls supports post-quantum signature schemes (ML-DSA, SLH-DSA) for certificate authentication via the rustls-pki-types crate.",
	},

	// .NET with PQC.
	"bouncycastle-pqc-dotnet": {
		Name:         "BouncyCastle PQC (.NET)",
		PQCReadiness: Hybrid,
		Notes:        "BouncyCastle's .NET port includes a PQC module with ML-KEM, ML-DSA, and SLH-DSA implementations.",
	},

	// wolfSSL with PQC.
	"wolfssl-pqc": {
		Name:         "wolfSSL 5.7+ (PQC)",
		PQCReadiness: Hybrid,
		Notes:        "wolfSSL 5.7+ supports ML-KEM, ML-DSA, and SLH-DSA natively in wolfCrypt. FIPS 140-3 validated. Hybrid TLS 1.3 key exchange.",
	},

	// GnuTLS with PQC.
	"gnutls-pqc": {
		Name:         "GnuTLS (with leancrypto PQC)",
		PQCReadiness: Hybrid,
		Notes:        "GnuTLS with leancrypto backend supports ML-KEM (up to 1024) and ML-DSA for TLS and certificate tools.",
	},

	// AWS s2n-tls with PQC.
	"s2n-tls": {
		Name:         "s2n-tls (AWS)",
		PQCReadiness: Hybrid,
		Notes:        "AWS TLS library. Supports hybrid PQC key exchange (X25519+ML-KEM) via aws-lc backend. Production-ready.",
	},

	// Microsoft SymCrypt and .NET.
	"symcrypt": {
		Name:         "SymCrypt (Microsoft)",
		PQCReadiness: Hybrid,
		Notes:        "Microsoft's core crypto library. Native ML-KEM, ML-DSA, and SLH-DSA support in Windows 11 24H2+ and Server 2025 via CNG API.",
	},
	"dotnet-pqc": {
		Name:         ".NET 10 PQC",
		PQCReadiness: Hybrid,
		Notes:        ".NET 10 includes native ML-KEM, ML-DSA, and SLH-DSA support via System.Security.Cryptography backed by CNG/SymCrypt.",
	},

	// Botan with PQC.
	"botan-pqc": {
		Name:         "Botan 3.x (PQC)",
		PQCReadiness: Hybrid,
		Notes:        "Botan 3.x C++ crypto library with mature PQC support: ML-KEM, ML-DSA, SLH-DSA, XMSS, and LMS.",
	},

	// libgcrypt with PQC.
	"libgcrypt-pqc": {
		Name:         "libgcrypt 1.12+ (PQC)",
		PQCReadiness: Hybrid,
		Notes:        "libgcrypt 1.12+ adds ML-DSA and ML-KEM support for GnuPG and other GNU crypto tools.",
	},

	// GnuPG with PQC.
	"gpg-pqc": {
		Name:         "GnuPG PQC",
		PQCReadiness: Hybrid,
		Notes:        "GnuPG is integrating ML-KEM for post-quantum encryption in OpenPGP messages.",
	},

	// OpenSSL 3.5+.
	"openssl3.5": {
		Name:         "OpenSSL 3.5+",
		PQCReadiness: Hybrid,
		Notes:        "OpenSSL 3.5 ships all NIST PQC algorithms (ML-KEM, ML-DSA, SLH-DSA) as built-in EVP_PKEY algorithms. Full hybrid TLS support.",
	},

	// Go 1.24+ crypto/mlkem.
	"crypto/mlkem": {
		Name:         "crypto/mlkem (Go 1.24+ stdlib)",
		PQCReadiness: Hybrid,
		Notes:        "Go 1.24+ includes crypto/mlkem768 in the stdlib. Experimental ML-KEM-768 support in crypto/tls for hybrid key exchange.",
	},

	// Crypto4A HSM.
	"crypto4a": {
		Name:         "Crypto4A QxHSM",
		PQCReadiness: Hybrid,
		Notes:        "Crypto-agile and quantum-safe HSM supporting ML-KEM, ML-DSA, SLH-DSA, XMSS, and LMS. FIPS 140-3 validated.",
	},

	// ---------------------------------------------------------------------------
	// PQC-native: first-class PQC algorithm support
	// ---------------------------------------------------------------------------

	// Open Quantum Safe project.
	"liboqs": {
		Name:         "liboqs (C)",
		PQCReadiness: PQCNative,
		Notes:        "Open Quantum Safe library provides native implementations of all NIST PQC standards: ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), and FN-DSA (FIPS 206). Written in C with bindings for many languages.",
	},
	"liboqs-python": {
		Name:         "liboqs-python",
		PQCReadiness: PQCNative,
		Notes:        "Python bindings for liboqs. Provides all NIST PQC algorithms through a Pythonic API.",
	},
	"oqs-provider": {
		Name:         "oqs-provider",
		PQCReadiness: PQCNative,
		Notes:        "Open Quantum Safe provider for OpenSSL 3.x. Enables all NIST PQC algorithms through the OpenSSL provider interface.",
	},
	"oqs-openssl": {
		Name:         "oqs-provider (OpenSSL 3.x)",
		PQCReadiness: PQCNative,
		Notes:        "The oqs-provider adds ML-KEM, ML-DSA, SLH-DSA, and FN-DSA to OpenSSL 3.x via the provider mechanism.",
	},
	"liboqs-java": {
		Name:         "liboqs-java",
		PQCReadiness: PQCNative,
		Notes:        "Java bindings for liboqs via JNI. Provides all NIST PQC algorithms to Java applications.",
	},
	"liboqs-go": {
		Name:         "liboqs-go",
		PQCReadiness: PQCNative,
		Notes:        "Go bindings for liboqs. Provides all NIST PQC algorithms to Go applications.",
	},
	"liboqs-rust": {
		Name:         "liboqs-rust",
		PQCReadiness: PQCNative,
		Notes:        "Rust bindings for liboqs. Provides all NIST PQC algorithms to Rust applications.",
	},

	// Bouncy Castle PQC module.
	"bouncycastle-pqc": {
		Name:         "Bouncy Castle PQC (Java)",
		PQCReadiness: PQCNative,
		Notes:        "Bouncy Castle provides a dedicated PQC module (bcpkix-pqc, bcutil-pqc) with native implementations of ML-KEM, ML-DSA, SLH-DSA, and FN-DSA.",
	},
	"bc-pqc": {
		Name:         "Bouncy Castle PQC module",
		PQCReadiness: PQCNative,
		Notes:        "The bcprov-pqc and bcpkix-pqc artifacts provide NIST PQC algorithm implementations for Java and .NET.",
	},

	// Go native PQC (experimental / in-progress).
	"filippo.io/mlkem": {
		Name:         "filippo.io/mlkem (Go)",
		PQCReadiness: PQCNative,
		Notes:        "Filippo Valsorda's Go implementation of ML-KEM (Kyber). Production-quality pure-Go PQC. Used in experimental Go TLS deployments.",
	},
	"filippo.io/nistpqc": {
		Name:         "filippo.io/nistpqc (Go)",
		PQCReadiness: PQCNative,
		Notes:        "Filippo Valsorda's Go implementations of NIST PQC algorithms including ML-KEM and ML-DSA.",
	},

	// Cloudflare circl PQC.
	"circl-pqc": {
		Name:         "cloudflare/circl PQC (Go)",
		PQCReadiness: PQCNative,
		Notes:        "Cloudflare's circl library includes production-quality PQC implementations: ML-KEM, ML-DSA, SLH-DSA, and HPKE with PQC KEMs.",
	},

	// Signal / libsignal.
	"libsignal": {
		Name:         "libsignal (Signal Protocol)",
		PQCReadiness: PQCNative,
		Notes:        "Signal's cryptographic library has integrated PQXDH (post-quantum extended Diffie-Hellman) for quantum-resistant key agreement.",
	},
	"signal-pqxdh": {
		Name:         "PQXDH (Signal)",
		PQCReadiness: PQCNative,
		Notes:        "Post-Quantum Extended Diffie-Hellman key agreement used in Signal. Combines X3DH with post-quantum KEM.",
	},

	// WireGuard / Noise protocol.
	"wireguard-pqc": {
		Name:         "WireGuard PQC variant",
		PQCReadiness: PQCNative,
		Notes:        "WireGuard has experimental PQC variants using ML-KEM for key exchange and ML-DSA for authentication.",
	},
	"noise-pqc": {
		Name:         "Noise Protocol Framework PQC",
		PQCReadiness: PQCNative,
		Notes:        "The Noise Protocol Framework supports PQC handshake patterns using ML-KEM and ML-DSA for post-quantum key agreement and authentication.",
	},

	// Apple platforms.
	"apple-security-pqc": {
		Name:         "Apple Security Framework (PQC)",
		PQCReadiness: PQCNative,
		Notes:        "Apple's Security Framework (iOS 18+, macOS 15+) supports ML-KEM, ML-DSA, and SLH-DSA through the SecKey and CryptoKit APIs.",
	},
	"apple-cryptokit-pqc": {
		Name:         "Apple CryptoKit PQC",
		PQCReadiness: PQCNative,
		Notes:        "Apple CryptoKit (Swift) provides ML-KEM and ML-DSA implementations for iOS 18+ and macOS 15+.",
	},

	// libsodium PQC (upcoming).
	"sodium-pqc": {
		Name:         "libsodium PQC (planned)",
		PQCReadiness: PQCNative,
		Notes:        "The libsodium project has planned PQC algorithm support. Not yet released as of early 2026.",
	},

	// Mozilla NSS PQC.
	"nss-pqc": {
		Name:         "NSS PQC (Mozilla)",
		PQCReadiness: PQCNative,
		Notes:        "Mozilla NSS has experimental PQC support for ML-KEM and ML-DSA in nightly builds. Used in Firefox's post-quantum experiments.",
	},

	// BoringSSL native PQC.
	"boringssl-pqc": {
		Name:         "BoringSSL PQC",
		PQCReadiness: PQCNative,
		Notes:        "BoringSSL has native ML-KEM and ML-DSA implementations. Used in Chrome's PQC experiments and Google's internal services.",
	},

	// OpenSSL 3.2+ native.
	"openssl-mlkem": {
		Name:         "OpenSSL 3.2+ ML-KEM",
		PQCReadiness: PQCNative,
		Notes:        "OpenSSL 3.2 ships ML-KEM-512/768/1024 as built-in EVP_PKEY algorithms. No external provider needed.",
	},
	"openssl-mldsa": {
		Name:         "OpenSSL 3.2+ ML-DSA",
		PQCReadiness: PQCNative,
		Notes:        "OpenSSL 3.2 ships ML-DSA-44/65/87 as built-in signature algorithms.",
	},
	"openssl-slhdsa": {
		Name:         "OpenSSL 3.4+ SLH-DSA",
		PQCReadiness: PQCNative,
		Notes:        "OpenSSL 3.4 adds SLH-DSA (SPHINCS+) as a built-in signature algorithm.",
	},

	// IETF TLS drafts.
	"tls-pqc": {
		Name:         "TLS 1.3 with PQC key exchange",
		PQCReadiness: PQCNative,
		Notes:        "IETF drafts for hybrid and pure-PQC key exchange in TLS 1.3 (e.g., X25519+ML-KEM, pure ML-KEM). Supported by BoringSSL and OpenSSL 3.2+.",
	},
	"tls-pqc-signatures": {
		Name:         "TLS 1.3 PQC signature schemes",
		PQCReadiness: PQCNative,
		Notes:        "IETF drafts for PQC signature algorithms in TLS 1.3 certificate authentication (ML-DSA, SLH-DSA). Supported by BoringSSL and rustls.",
	},

	// PQClean reference implementations.
	"pqclean": {
		Name:         "PQClean",
		PQCReadiness: PQCNative,
		Notes:        "Clean, portable C implementations of all NIST PQC algorithms (ML-KEM, ML-DSA, SLH-DSA, FN-DSA). Designed for integration into other libraries.",
	},

	// PQ Code Package (Linux Foundation / PQCA).
	"pq-code-package": {
		Name:         "PQ Code Package (PQCA)",
		PQCReadiness: PQCNative,
		Notes:        "Linux Foundation high-assurance PQC implementations. Part of the Post-Quantum Cryptography Alliance (PQCA).",
	},

	// leancrypto.
	"leancrypto": {
		Name:         "leancrypto (C)",
		PQCReadiness: PQCNative,
		Notes:        "Minimal PQC crypto library in C. Native ML-KEM and ML-DSA implementations. Backend for GnuTLS PQC support.",
	},

	// CryptoNext Security QSL.
	"cryptonext-qsl": {
		Name:         "CryptoNext Quantum Safe Library",
		PQCReadiness: PQCNative,
		Notes:        "Multi-language PQC library (C, Rust, Python, Java) by CryptoNext Security. All NIST and ISO PQC algorithms with side-channel protections.",
	},

	// Additional liboqs bindings.
	"liboqs-dotnet": {
		Name:         "liboqs-.NET",
		PQCReadiness: PQCNative,
		Notes:        ".NET bindings for liboqs. Provides all NIST PQC algorithms to .NET applications.",
	},
	"liboqs-node": {
		Name:         "liboqs-node",
		PQCReadiness: PQCNative,
		Notes:        "Node.js bindings for liboqs. Provides all NIST PQC algorithms to Node.js applications.",
	},

	// EJBCA PQC PKI.
	"ejbca-pqc": {
		Name:         "EJBCA PQC (Keyfactor)",
		PQCReadiness: PQCNative,
		Notes:        "Open-source PKI CA/RA supporting pure and hybrid X.509 certificates with ML-DSA, ML-KEM, SLH-DSA, and LMS.",
	},

	// XiPKI.
	"xipki": {
		Name:         "XiPKI",
		PQCReadiness: PQCNative,
		Notes:        "Open-source PKI (Apache license) with ML-DSA, ML-KEM, and composite ML-DSA/ML-KEM certificate support.",
	},

	// PQShield.
	"pqshield": {
		Name:         "PQShield Libraries",
		PQCReadiness: PQCNative,
		Notes:        "PQShield provides software libraries and IP cores with ML-KEM, ML-DSA, and SLH-DSA for FPGA, ASIC, and software.",
	},

	// Mozilla NSS PQC (updated from experimental to native).
	"nss-pqc-native": {
		Name:         "NSS PQC (Mozilla, production)",
		PQCReadiness: PQCNative,
		Notes:        "Mozilla NSS production PQC builds with ML-KEM for TLS key exchange in Firefox. Used in Chrome and Firefox PQC experiments.",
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

// MatchBySubstring searches the catalog for any entry whose key is a substring
// of the given name. This handles cases where the dependency name includes a
// version suffix or package path (e.g. "openssl-3.2" matches "openssl3").
// Returns the first match found, or Unknown if no match.
func MatchBySubstring(name string) (CryptoLibrary, bool) {
	lower := toLower(name)
	// Exact match first.
	if lib, ok := Catalog[lower]; ok {
		return lib, true
	}
	// Substring match: find the longest matching key.
	var bestKey string
	var bestLib CryptoLibrary
	for key, lib := range Catalog {
		if stringsContains(lower, key) && len(key) > len(bestKey) {
			bestKey = key
			bestLib = lib
		}
	}
	if bestKey != "" {
		return bestLib, true
	}
	return CryptoLibrary{}, false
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

// stringsContains reports whether substr is within s.
func stringsContains(s, substr string) bool {
	if len(substr) > len(s) {
		return false
	}
	if substr == "" {
		return true
	}
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
