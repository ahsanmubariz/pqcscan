// Package ssh implements Module for SSH network analysis. It connects to an
// SSH server, captures the banner, performs a KEXINIT exchange, and emits
// findings for the negotiated host key, key exchange, cipher, and MAC
// algorithms with post-quantum risk assessments.
package ssh

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/cryptoutil"
	"github.com/pqc-assessment/pqcscan/pkg/model"
	"github.com/pqc-assessment/pqcscan/pkg/scanner"
	"github.com/pqc-assessment/pqcscan/pkg/target"
)

// Module implements scanner.Module for SSH scanning.
type Module struct {
	name string
}

// NewDefault returns a Module with the canonical name "ssh".
func NewDefault() *Module {
	return &Module{name: "ssh"}
}

// NewWithName returns a Module with an explicit name. It exists to support
// tests that must register multiple SSH modules without colliding.
func NewWithName(name string) *Module {
	return &Module{name: name}
}

func (m *Module) Name() string               { return m.name }
func (m *Module) TargetKinds() []target.Kind { return []target.Kind{target.Host} }

// Scan connects to the SSH server specified by target.Location, captures the
// server banner, performs a KEXINIT exchange, and emits per-algorithm
// findings. Authentication is not required — the scan stops after the
// handshake phase.
//
// Connection or handshake errors are attached to findings as metadata rather
// than bubbling up as hard failures, so callers still receive actionable
// information (e.g. banner parse succeeded but KEX failed).
func (m *Module) Scan(ctx context.Context, cfg config.Module, t target.Target) ([]model.Finding, error) {
	if !cfg.Enabled {
		return nil, nil
	}

	host, port, err := net.SplitHostPort(t.Location)
	if err != nil {
		host = t.Location
		port = "22"
	}
	addr := net.JoinHostPort(host, port)

	findings := []model.Finding{}

	// Guard against nil context (e.g. from tests or callers that pass nil).
	if ctx == nil {
		ctx = context.Background()
	}

	// Dial with a timeout derived from the context or a sane default.
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		findings = append(findings, m.errorFinding(addr, fmt.Sprintf("dial %s: %v", addr, err)))
		return findings, nil
	}
	defer rawConn.Close()

	// Perform the KEXINIT. The SSH library handles banner exchange as part
	// of the handshake, so we must NOT read the banner as raw bytes before
	// passing the connection to NewClientConn — doing so would consume the
	// banner and break the handshake. Instead we extract the banner from
	// sshConn.ServerVersion() after the handshake completes.
	sshConn, chans, reqs, handshakeErr := ssh.NewClientConn(rawConn, addr, clientConfig(""))
	if handshakeErr != nil {
		findings = append(findings, m.errorFinding(addr, fmt.Sprintf("handshake: %v", handshakeErr)))
		return findings, nil
	}
	// Drain channels in goroutines so the connection doesn't hang waiting
	// for the application to service them. We don't open any channels
	// ourselves, so these will be closed when the connection is closed.
	go ssh.DiscardRequests(reqs)
	go func() {
		for range chans {
		}
	}()
	defer sshConn.Close()

	// Extract the banner from the connection metadata. ServerVersion()
	// returns the raw banner string (e.g. "SSH-2.0-OpenSSH_9.1").
	banner := string(sshConn.ServerVersion())
	if banner != "" {
		findings = append(findings, m.bannerFinding(addr, banner))
	}

	// Extract negotiated algorithms. The AlgorithmsConnMetadata
	// interface is implemented by the concrete connection returned from
	// NewClientConn.
	var algs ssh.NegotiatedAlgorithms
	if algConn, ok := sshConn.(ssh.AlgorithmsConnMetadata); ok {
		algs = algConn.Algorithms()
	}

	// Emit one finding per algorithm category.
	if algs.HostKey != "" {
		findings = append(findings, m.hostKeyFinding(addr, algs.HostKey))
	}
	if algs.KeyExchange != "" {
		findings = append(findings, m.kexFinding(addr, algs.KeyExchange))
	}
	if algs.Read.Cipher != "" {
		findings = append(findings, m.cipherFinding(addr, algs.Read.Cipher, "read"))
	}
	if algs.Write.Cipher != "" {
		findings = append(findings, m.cipherFinding(addr, algs.Write.Cipher, "write"))
	}
	if algs.Read.MAC != "" {
		findings = append(findings, m.macFinding(addr, algs.Read.MAC, "read"))
	}
	if algs.Write.MAC != "" {
		findings = append(findings, m.macFinding(addr, algs.Write.MAC, "write"))
	}

	return findings, nil
}

// clientConfig builds a minimal ClientConfig that intentionally skips
// authentication. No auth methods are supplied, so the handshake will
// terminate immediately after KEX — exactly what we want for banner +
// algorithm enumeration.
func clientConfig(user string) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:            user,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
		Config: ssh.Config{
			KeyExchanges: []string{
				ssh.KeyExchangeCurve25519,
				ssh.KeyExchangeDH14SHA256,
				ssh.InsecureKeyExchangeDH14SHA1,
				ssh.InsecureKeyExchangeDH1SHA1,
				ssh.KeyExchangeMLKEM768X25519,
			},
			Ciphers: []string{
				ssh.CipherAES128GCM,
				ssh.CipherAES256GCM,
				ssh.CipherAES256CTR,
				ssh.CipherAES128CTR,
				ssh.InsecureCipherAES128CBC,
				ssh.InsecureCipherTripleDESCBC,
			},
			MACs: []string{
				ssh.HMACSHA256ETM,
				ssh.HMACSHA512ETM,
				ssh.HMACSHA256,
				ssh.HMACSHA1,
				ssh.InsecureHMACSHA196,
			},
		},
	}
}

// ---- Finding constructors -------------------------------------------------

func (m *Module) bannerFinding(addr, banner string) model.Finding {
	flavor, version := parseBanner(banner)
	risk := classifyBanner(flavor, version)
	severity := cryptoutil.RiskToSeverity(risk.Level)

	return model.Finding{
		ID:     fmt.Sprintf("%s:ssh:banner:%s", m.name, addr),
		Module: m.name,
		Asset: model.Asset{
			Type:     "host",
			Location: addr,
			Metadata: map[string]string{
				"banner":      banner,
				"ssh_flavor":  flavor,
				"ssh_version": version,
			},
		},
		Severity:    severity,
		Title:       fmt.Sprintf("SSH banner: %s", banner),
		Description: fmt.Sprintf("Server at %s presents SSH banner %q (flavor %s, version %s).", addr, banner, flavor, version),
		QuantumRisk: risk,
		Recommendations: []model.Recommendation{
			{
				Title:       "Review SSH server version",
				Description: "Verify that the SSH server version is patched and supports modern, quantum-resistant algorithms.",
				Action:      "review",
			},
		},
		DiscoveredAt: time.Now().UTC(),
	}
}

func (m *Module) hostKeyFinding(addr, algo string) model.Finding {
	risk := classifyHostKey(algo)
	severity := cryptoutil.RiskToSeverity(risk.Level)

	return model.Finding{
		ID:     fmt.Sprintf("%s:ssh:hostkey:%s:%s", m.name, addr, algo),
		Module: m.name,
		Asset: model.Asset{
			Type:     "host",
			Location: addr,
			Metadata: map[string]string{
				"host_key_algorithm": algo,
			},
		},
		Severity:    severity,
		Title:       fmt.Sprintf("SSH host key algorithm: %s", algo),
		Description: fmt.Sprintf("Server %s negotiated host key algorithm %s.", addr, algo),
		QuantumRisk: risk,
		Recommendations: []model.Recommendation{
			{
				Title:       "Migrate to Ed25519 or PQC host keys",
				Description: "Ed25519 provides the strongest classical host-key algorithm; PQC host keys are preferred where supported.",
				Action:      "upgrade",
			},
		},
		DiscoveredAt: time.Now().UTC(),
	}
}

func (m *Module) kexFinding(addr, algo string) model.Finding {
	risk := classifyKEX(algo)
	severity := cryptoutil.RiskToSeverity(risk.Level)

	return model.Finding{
		ID:     fmt.Sprintf("%s:ssh:kex:%s:%s", m.name, addr, algo),
		Module: m.name,
		Asset: model.Asset{
			Type:     "host",
			Location: addr,
			Metadata: map[string]string{
				"kex_algorithm": algo,
			},
		},
		Severity:    severity,
		Title:       fmt.Sprintf("SSH key exchange algorithm: %s", algo),
		Description: fmt.Sprintf("Server %s negotiated key exchange algorithm %s.", addr, algo),
		QuantumRisk: risk,
		Recommendations: []model.Recommendation{
			{
				Title:       "Enable post-quantum key exchange",
				Description: "Prefer sntrup761x25519-sha512@openssh.com (ML-KEM+X25519 hybrid) for quantum-resistant key exchange.",
				Action:      "upgrade",
			},
		},
		DiscoveredAt: time.Now().UTC(),
	}
}

func (m *Module) cipherFinding(addr, algo, direction string) model.Finding {
	risk := classifyCipher(algo)
	severity := cryptoutil.RiskToSeverity(risk.Level)

	return model.Finding{
		ID:     fmt.Sprintf("%s:ssh:cipher:%s:%s:%s", m.name, addr, direction, algo),
		Module: m.name,
		Asset: model.Asset{
			Type:     "host",
			Location: addr,
			Metadata: map[string]string{
				"cipher":    algo,
				"direction": direction,
			},
		},
		Severity:    severity,
		Title:       fmt.Sprintf("SSH cipher (%s): %s", direction, algo),
		Description: fmt.Sprintf("Server %s negotiated %s-direction cipher %s.", addr, direction, algo),
		QuantumRisk: risk,
		Recommendations: []model.Recommendation{
			{
				Title:       "Use AEAD ciphers (AES-GCM)",
				Description: "Prefer AEAD ciphers such as aes128-gcm@openssh.com for authenticated encryption.",
				Action:      "upgrade",
			},
		},
		DiscoveredAt: time.Now().UTC(),
	}
}

func (m *Module) macFinding(addr, algo, direction string) model.Finding {
	risk := classifyMAC(algo)
	severity := cryptoutil.RiskToSeverity(risk.Level)

	return model.Finding{
		ID:     fmt.Sprintf("%s:ssh:mac:%s:%s:%s", m.name, addr, direction, algo),
		Module: m.name,
		Asset: model.Asset{
			Type:     "host",
			Location: addr,
			Metadata: map[string]string{
				"mac":       algo,
				"direction": direction,
			},
		},
		Severity:    severity,
		Title:       fmt.Sprintf("SSH MAC (%s): %s", direction, algo),
		Description: fmt.Sprintf("Server %s negotiated %s-direction MAC %s.", addr, direction, algo),
		QuantumRisk: risk,
		Recommendations: []model.Recommendation{
			{
				Title:       "Use ETM or AEAD MACs",
				Description: "Prefer Encrypt-then-MAC variants (hmac-sha2-256-etm@openssh.com) or rely on AEAD ciphers.",
				Action:      "upgrade",
			},
		},
		DiscoveredAt: time.Now().UTC(),
	}
}

func (m *Module) errorFinding(addr, msg string) model.Finding {
	return model.Finding{
		ID:     fmt.Sprintf("%s:ssh:error:%s", m.name, addr),
		Module: m.name,
		Asset: model.Asset{
			Type:     "host",
			Location: addr,
			Metadata: map[string]string{
				"error": msg,
			},
		},
		Severity:    model.SeverityInfo,
		Title:       fmt.Sprintf("SSH scan error for %s", addr),
		Description: msg,
		QuantumRisk: model.QuantumRisk{
			Level:     "unknown",
			Reason:    "Scan encountered an error; no quantum assessment is possible.",
			Algorithm: "unknown",
		},
		Recommendations: []model.Recommendation{
			{
				Title:       "Verify SSH service is reachable",
				Description: "Check network connectivity, firewall rules, and that the SSH service is running on the expected port.",
				Action:      "review",
			},
		},
		DiscoveredAt: time.Now().UTC(),
	}
}

// ---- Banner parsing -------------------------------------------------------

// parseBanner extracts the flavor and version from a banner string of the
// form "SSH-2.0-OpenSSH_9.1". Returns ("unknown", "") if the banner does
// not match the expected format.
func parseBanner(banner string) (flavor, version string) {
	if !strings.HasPrefix(banner, "SSH-") {
		return "unknown", ""
	}
	// Strip the "SSH-2.0-" (or "SSH-1.99-") prefix.
	rest := banner
	if idx := strings.Index(rest, "-"); idx >= 0 {
		rest = rest[idx+1:]
		// Some banners have a second dash for the protocol version (SSH-2.0-...).
		// Skip past it if the remainder starts with a digit.
		if idx = strings.Index(rest, "-"); idx >= 0 && len(rest) > idx+1 && rest[idx+1] >= '0' && rest[idx+1] <= '9' {
			// Secondary protocol version — skip it too.
			rest = rest[idx+1:]
		} else if idx >= 0 {
			rest = rest[idx+1:]
		}
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return "unknown", ""
	}
	// Try to split flavor and version on underscore, dash, space, or slash.
	flavor = rest
	version = ""
	for _, sep := range []string{"_", "-", " ", "/"} {
		if i := strings.Index(rest, sep); i >= 0 {
			flavor = rest[:i]
			version = rest[i+1:]
			break
		}
	}
	return flavor, version
}

// ---- Banner risk classification ------------------------------------------

func classifyBanner(flavor, version string) model.QuantumRisk {
	lower := strings.ToLower(flavor)
	switch {
	case strings.Contains(lower, "openssh"):
		// OpenSSH ≥ 9.0 ships with PQC key exchange support.
		if version == "" {
			return model.QuantumRisk{
				Level:     "medium",
				Reason:    "OpenSSH detected; version unknown. Modern OpenSSH (≥9.0) supports PQC key exchange.",
				Algorithm: "OpenSSH",
			}
		}
		return model.QuantumRisk{
			Level:     "medium",
			Reason:    fmt.Sprintf("OpenSSH %s detected. Verify PQC key exchange (sntrup761x25519-sha512) is enabled.", version),
			Algorithm: "OpenSSH",
		}
	case strings.Contains(lower, "dropbear"):
		return model.QuantumRisk{
			Level:     "high",
			Reason:    "Dropbear SSH does not currently support post-quantum key exchange.",
			Algorithm: "Dropbear",
		}
	case strings.Contains(lower, "libssh"):
		return model.QuantumRisk{
			Level:     "medium",
			Reason:    "libssh detected; PQC support depends on version and build configuration.",
			Algorithm: "libssh",
		}
	default:
		return model.QuantumRisk{
			Level:     "unknown",
			Reason:    fmt.Sprintf("Unknown SSH flavor %q; manual review required.", flavor),
			Algorithm: flavor,
		}
	}
}

// ---- Algorithm risk classification ----------------------------------------

// classifyHostKey maps a host key algorithm to a QuantumRisk.
//
// Rules:
//   - Ed25519: Low (strongest classical, 128-bit security)
//   - ECDSA P-256/P-384/P-521: High (vulnerable to Shor's algorithm)
//   - RSA (any size): High (vulnerable to Shor's algorithm)
//   - DSA: Critical (deprecated, small subgroup attacks)
func classifyHostKey(algo string) model.QuantumRisk {
	lower := strings.ToLower(algo)
	switch {
	case strings.Contains(lower, "ed25519"):
		return model.QuantumRisk{
			Level:     "low",
			Reason:    "Ed25519 provides 128-bit classical security with strong side-channel resistance.",
			Algorithm: algo,
		}
	case strings.Contains(lower, "ecdsa"):
		return model.QuantumRisk{
			Level:     "high",
			Reason:    fmt.Sprintf("%s is vulnerable to Shor's algorithm for the discrete-log problem.", algo),
			Algorithm: algo,
		}
	case strings.Contains(lower, "rsa") || strings.Contains(lower, "rsa-sha2"):
		return model.QuantumRisk{
			Level:     "high",
			Reason:    fmt.Sprintf("%s is vulnerable to Shor's integer-factoring algorithm.", algo),
			Algorithm: algo,
		}
	case strings.Contains(lower, "dsa") || strings.Contains(lower, "ssh-dss"):
		return model.QuantumRisk{
			Level:     "critical",
			Reason:    fmt.Sprintf("%s is deprecated and vulnerable to both classical and quantum attacks.", algo),
			Algorithm: algo,
		}
	default:
		return model.QuantumRisk{
			Level:     "unknown",
			Reason:    fmt.Sprintf("Unknown host key algorithm %q; manual review required.", algo),
			Algorithm: algo,
		}
	}
}

// classifyKEX maps a key exchange algorithm to a QuantumRisk.
//
// Rules:
//   - sntrup761x25519-sha512 / mlkem768x25519-sha256: Low (PQC hybrid)
//   - curve25519-sha256: Low (strong ECDH, 128-bit security)
//   - ecdh-sha2-nistp256/384/521: High (vulnerable to Shor's algorithm)
//   - diffie-hellman-group14-sha256: High (finite-field DH, vulnerable to Shor's)
//   - diffie-hellman-group14-sha1: High (weak hash + vulnerable to Shor's)
//   - diffie-hellman-group1-sha1: Critical (weak group + weak hash)
//   - diffie-hellman-group-exchange-sha1: Critical (weak hash)
//   - diffie-hellman-group-exchange-sha256: High (vulnerable to Shor's)
func classifyKEX(algo string) model.QuantumRisk {
	switch algo {
	case "sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256":
		return model.QuantumRisk{
			Level:       "low",
			Reason:      fmt.Sprintf("%s is a post-quantum hybrid key exchange (ML-KEM + X25519).", algo),
			Algorithm:   algo,
			StandardRef: "NIST FIPS 203",
		}
	case "curve25519-sha256", "curve25519-sha256@libssh.org":
		return model.QuantumRisk{
			Level:     "low",
			Reason:    fmt.Sprintf("%s provides 128-bit classical security via Curve25519 ECDH.", algo),
			Algorithm: algo,
		}
	case "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521":
		return model.QuantumRisk{
			Level:     "high",
			Reason:    fmt.Sprintf("%s is vulnerable to Shor's algorithm for the elliptic-curve discrete-log problem.", algo),
			Algorithm: algo,
		}
	case "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512":
		return model.QuantumRisk{
			Level:     "high",
			Reason:    fmt.Sprintf("%s uses finite-field Diffie-Hellman, which is vulnerable to Shor's algorithm.", algo),
			Algorithm: algo,
		}
	case "diffie-hellman-group14-sha1":
		return model.QuantumRisk{
			Level:     "high",
			Reason:    "diffie-hellman-group14-sha1 uses SHA-1 (weak hash) and is vulnerable to Shor's algorithm.",
			Algorithm: algo,
		}
	case "diffie-hellman-group1-sha1":
		return model.QuantumRisk{
			Level:     "critical",
			Reason:    "diffie-hellman-group1-sha1 uses a 768-bit group and SHA-1; vulnerable to classical and quantum attacks.",
			Algorithm: algo,
		}
	case "diffie-hellman-group-exchange-sha1":
		return model.QuantumRisk{
			Level:     "critical",
			Reason:    "diffie-hellman-group-exchange-sha1 uses SHA-1; vulnerable to classical and quantum attacks.",
			Algorithm: algo,
		}
	case "diffie-hellman-group-exchange-sha256":
		return model.QuantumRisk{
			Level:     "high",
			Reason:    "diffie-hellman-group-exchange-sha256 uses finite-field DH, which is vulnerable to Shor's algorithm.",
			Algorithm: algo,
		}
	default:
		return model.QuantumRisk{
			Level:     "unknown",
			Reason:    fmt.Sprintf("Unknown key exchange algorithm %q; manual review required.", algo),
			Algorithm: algo,
		}
	}
}

// classifyCipher maps a cipher algorithm to a QuantumRisk.
//
// Rules:
//   - AES-GCM (AEAD): Low
//   - AES-CTR: Low
//   - AES-CBC: High (padding oracle attacks, no authentication)
//   - 3DES-CBC: Critical (Sweet32, 64-bit block)
//   - RC4 / none: Critical
func classifyCipher(algo string) model.QuantumRisk {
	switch algo {
	case "aes128-gcm@openssh.com", "aes256-gcm@openssh.com":
		return model.QuantumRisk{
			Level:     "low",
			Reason:    fmt.Sprintf("%s is an AEAD cipher providing authenticated encryption.", algo),
			Algorithm: algo,
		}
	case "aes128-ctr", "aes192-ctr", "aes256-ctr":
		return model.QuantumRisk{
			Level:     "low",
			Reason:    fmt.Sprintf("%s is a modern stream cipher with sufficient key size.", algo),
			Algorithm: algo,
		}
	case "aes128-cbc", "aes192-cbc", "aes256-cbc":
		return model.QuantumRisk{
			Level:     "high",
			Reason:    fmt.Sprintf("%s uses CBC mode without built-in authentication; vulnerable to padding oracle attacks.", algo),
			Algorithm: algo,
		}
	case "3des-cbc":
		return model.QuantumRisk{
			Level:     "critical",
			Reason:    "3des-cbc has a 64-bit block size and is vulnerable to Sweet32 birthday attacks.",
			Algorithm: algo,
		}
	case "none":
		return model.QuantumRisk{
			Level:     "critical",
			Reason:    "No cipher (plaintext) provides no confidentiality.",
			Algorithm: algo,
		}
	default:
		return model.QuantumRisk{
			Level:     "unknown",
			Reason:    fmt.Sprintf("Unknown cipher algorithm %q; manual review required.", algo),
			Algorithm: algo,
		}
	}
}

// classifyMAC maps a MAC algorithm to a QuantumRisk.
//
// Rules:
//   - hmac-sha2-256 / hmac-sha2-512 (and ETM variants): Low
//   - hmac-sha1: High (SHA-1 collision attacks)
//   - hmac-sha1-96: Critical (truncated SHA-1)
//   - none: Critical
func classifyMAC(algo string) model.QuantumRisk {
	switch algo {
	case "hmac-sha2-256", "hmac-sha2-512",
		"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com":
		return model.QuantumRisk{
			Level:     "low",
			Reason:    fmt.Sprintf("%s uses SHA-2 and provides strong integrity protection.", algo),
			Algorithm: algo,
		}
	case "hmac-sha1":
		return model.QuantumRisk{
			Level:     "high",
			Reason:    "hmac-sha1 uses SHA-1, which has known collision attacks.",
			Algorithm: algo,
		}
	case "hmac-sha1-96":
		return model.QuantumRisk{
			Level:     "critical",
			Reason:    "hmac-sha1-96 truncates SHA-1 to 96 bits, further weakening integrity protection.",
			Algorithm: algo,
		}
	case "none":
		return model.QuantumRisk{
			Level:     "critical",
			Reason:    "No MAC provides no integrity protection.",
			Algorithm: algo,
		}
	default:
		return model.QuantumRisk{
			Level:     "unknown",
			Reason:    fmt.Sprintf("Unknown MAC algorithm %q; manual review required.", algo),
			Algorithm: algo,
		}
	}
}

// ---- Test helpers ---------------------------------------------------------

// generateHostKey generates a fresh ECDSA P-256 host key for use in mock
// SSH servers during tests.
func generateHostKey() (ssh.Signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ECDSA key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return nil, fmt.Errorf("new signer from key: %w", err)
	}
	return signer, nil
}

// newMockServerConn starts a mock SSH server on an in-process pipe and
// returns the client net.Conn that the caller should hand to
// ssh.NewClientConn, plus a cleanup function. The server is configured
// with the supplied key exchanges, MACs, and host key algorithms.
func newMockServerConn(kexAlgos, macs, ciphers []string) (clientConn net.Conn, cleanup func(), err error) {
	srvPipe, clientPipe := net.Pipe()
	cleanup = func() {
		srvPipe.Close()
		clientPipe.Close()
	}

	signer, err := generateHostKey()
	if err != nil {
		cleanup()
		return nil, nil, err
	}

	srvCfg := &ssh.ServerConfig{
		NoClientAuth:  true,
		ServerVersion: "SSH-2.0-OpenSSH_9.1",
	}
	srvCfg.AddHostKey(signer)
	// Override the default algorithm lists with the test-supplied values.
	srvCfg.Config = ssh.Config{
		KeyExchanges: kexAlgos,
		Ciphers:      ciphers,
		MACs:         macs,
	}

	// Start the server in a goroutine. We don't need the returned channels
	// for the tests — the client side drives the handshake.
	go func() {
		sshConn, chans, reqs, srvErr := ssh.NewServerConn(srvPipe, srvCfg)
		if srvErr != nil {
			// Handshake failed on the server side; the client will see it.
			return
		}
		go ssh.DiscardRequests(reqs)
		for range chans {
		}
		_ = sshConn
	}()

	return clientPipe, cleanup, nil
}

func init() {
	scanner.Register(NewDefault())
}
