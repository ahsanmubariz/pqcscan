package ssh

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/target"
)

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

// ---------------------------------------------------------------------------
// Banner parsing tests
// ---------------------------------------------------------------------------

func TestSSHParseBanner(t *testing.T) {
	tests := []struct {
		name        string
		banner      string
		wantFlavor  string
		wantVersion string
	}{
		{
			name:        "OpenSSH standard",
			banner:      "SSH-2.0-OpenSSH_9.1",
			wantFlavor:  "OpenSSH",
			wantVersion: "9.1",
		},
		{
			name:        "OpenSSH with Ubuntu patch",
			banner:      "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1",
			wantFlavor:  "OpenSSH",
			wantVersion: "8.9p1 Ubuntu-3ubuntu0.1",
		},
		{
			name:        "Dropbear",
			banner:      "SSH-2.0-dropbear_2020.81",
			wantFlavor:  "dropbear",
			wantVersion: "2020.81",
		},
		{
			name:        "libssh",
			banner:      "SSH-2.0-libssh_0.9.6",
			wantFlavor:  "libssh",
			wantVersion: "0.9.6",
		},
		{
			name:        "Generic SSH-2.0",
			banner:      "SSH-2.0-Cisco-1.25",
			wantFlavor:  "Cisco",
			wantVersion: "1.25",
		},
		{
			name:        "SSH-1.99 backward compatibility",
			banner:      "SSH-1.99-OpenSSH_7.4",
			wantFlavor:  "OpenSSH",
			wantVersion: "7.4",
		},
		{
			name:        "Trailing CRLF",
			banner:      "SSH-2.0-OpenSSH_9.1\r\n",
			wantFlavor:  "OpenSSH",
			wantVersion: "9.1",
		},
		{
			name:        "Empty string",
			banner:      "",
			wantFlavor:  "unknown",
			wantVersion: "",
		},
		{
			name:        "Missing SSH prefix",
			banner:      "not-an-ssh-banner",
			wantFlavor:  "unknown",
			wantVersion: "",
		},
		{
			name:        "No version separator",
			banner:      "SSH-2.0-ServerName",
			wantFlavor:  "ServerName",
			wantVersion: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotFlavor, gotVersion := parseBanner(tt.banner)
			if gotFlavor != tt.wantFlavor {
				t.Errorf("parseBanner(%q) flavor = %q, want %q", tt.banner, gotFlavor, tt.wantFlavor)
			}
			if gotVersion != tt.wantVersion {
				t.Errorf("parseBanner(%q) version = %q, want %q", tt.banner, gotVersion, tt.wantVersion)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// KEX classification tests
// ---------------------------------------------------------------------------

func TestSSHClassifyKEX(t *testing.T) {
	tests := []struct {
		name     string
		algo     string
		wantLvl  string
		wantAlgo string
	}{
		{
			name:     "PQC hybrid (sntrup761x25519)",
			algo:     "sntrup761x25519-sha512@openssh.com",
			wantLvl:  "low",
			wantAlgo: "sntrup761x25519-sha512@openssh.com",
		},
		{
			name:     "PQC hybrid (mlkem768x25519)",
			algo:     "mlkem768x25519-sha256",
			wantLvl:  "low",
			wantAlgo: "mlkem768x25519-sha256",
		},
		{
			name:     "Curve25519",
			algo:     "curve25519-sha256",
			wantLvl:  "low",
			wantAlgo: "curve25519-sha256",
		},
		{
			name:     "Curve25519 libssh alias",
			algo:     "curve25519-sha256@libssh.org",
			wantLvl:  "low",
			wantAlgo: "curve25519-sha256@libssh.org",
		},
		{
			name:     "ECDH P-256",
			algo:     "ecdh-sha2-nistp256",
			wantLvl:  "high",
			wantAlgo: "ecdh-sha2-nistp256",
		},
		{
			name:     "ECDH P-384",
			algo:     "ecdh-sha2-nistp384",
			wantLvl:  "high",
			wantAlgo: "ecdh-sha2-nistp384",
		},
		{
			name:     "DH group14 sha256",
			algo:     "diffie-hellman-group14-sha256",
			wantLvl:  "high",
			wantAlgo: "diffie-hellman-group14-sha256",
		},
		{
			name:     "DH group14 sha1",
			algo:     "diffie-hellman-group14-sha1",
			wantLvl:  "high",
			wantAlgo: "diffie-hellman-group14-sha1",
		},
		{
			name:     "DH group1 sha1",
			algo:     "diffie-hellman-group1-sha1",
			wantLvl:  "critical",
			wantAlgo: "diffie-hellman-group1-sha1",
		},
		{
			name:     "DH group-exchange sha1",
			algo:     "diffie-hellman-group-exchange-sha1",
			wantLvl:  "critical",
			wantAlgo: "diffie-hellman-group-exchange-sha1",
		},
		{
			name:     "DH group-exchange sha256",
			algo:     "diffie-hellman-group-exchange-sha256",
			wantLvl:  "high",
			wantAlgo: "diffie-hellman-group-exchange-sha256",
		},
		{
			name:     "Unknown algorithm",
			algo:     "totally-fake-kex-algo",
			wantLvl:  "unknown",
			wantAlgo: "totally-fake-kex-algo",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyKEX(tt.algo)
			if got.Level != tt.wantLvl {
				t.Errorf("classifyKEX(%q) level = %q, want %q", tt.algo, got.Level, tt.wantLvl)
			}
			if got.Algorithm != tt.wantAlgo {
				t.Errorf("classifyKEX(%q) algorithm = %q, want %q", tt.algo, got.Algorithm, tt.wantAlgo)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Host key classification tests
// ---------------------------------------------------------------------------

func TestSSHClassifyHostKey(t *testing.T) {
	tests := []struct {
		name    string
		algo    string
		wantLvl string
	}{
		{"Ed25519", "ssh-ed25519", "low"},
		{"ECDSA P-256", "ecdsa-sha2-nistp256", "high"},
		{"ECDSA P-384", "ecdsa-sha2-nistp384", "high"},
		{"RSA", "ssh-rsa", "high"},
		{"RSA-SHA2-256", "rsa-sha2-256", "high"},
		{"DSA", "ssh-dss", "critical"},
		{"Unknown", "fictional-algo", "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyHostKey(tt.algo)
			if got.Level != tt.wantLvl {
				t.Errorf("classifyHostKey(%q) level = %q, want %q", tt.algo, got.Level, tt.wantLvl)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Cipher classification tests
// ---------------------------------------------------------------------------

func TestSSHClassifyCipher(t *testing.T) {
	tests := []struct {
		name    string
		algo    string
		wantLvl string
	}{
		{"AES128-GCM", "aes128-gcm@openssh.com", "low"},
		{"AES256-GCM", "aes256-gcm@openssh.com", "low"},
		{"AES128-CTR", "aes128-ctr", "low"},
		{"AES256-CTR", "aes256-ctr", "low"},
		{"AES128-CBC", "aes128-cbc", "high"},
		{"3DES-CBC", "3des-cbc", "critical"},
		{"None", "none", "critical"},
		{"Unknown", "fictional-cipher", "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyCipher(tt.algo)
			if got.Level != tt.wantLvl {
				t.Errorf("classifyCipher(%q) level = %q, want %q", tt.algo, got.Level, tt.wantLvl)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// MAC classification tests
// ---------------------------------------------------------------------------

func TestSSHClassifyMAC(t *testing.T) {
	tests := []struct {
		name    string
		algo    string
		wantLvl string
	}{
		{"HMAC-SHA2-256", "hmac-sha2-256", "low"},
		{"HMAC-SHA2-512", "hmac-sha2-512", "low"},
		{"HMAC-SHA2-256-ETM", "hmac-sha2-256-etm@openssh.com", "low"},
		{"HMAC-SHA1", "hmac-sha1", "high"},
		{"HMAC-SHA1-96", "hmac-sha1-96", "critical"},
		{"None", "none", "critical"},
		{"Unknown", "fictional-mac", "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyMAC(tt.algo)
			if got.Level != tt.wantLvl {
				t.Errorf("classifyMAC(%q) level = %q, want %q", tt.algo, got.Level, tt.wantLvl)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Banner classification tests
// ---------------------------------------------------------------------------

func TestSSHClassifyBanner(t *testing.T) {
	tests := []struct {
		name     string
		flavor   string
		version  string
		wantLvl  string
		wantAlgo string
	}{
		{"OpenSSH with version", "OpenSSH", "9.1", "medium", "OpenSSH"},
		{"OpenSSH no version", "OpenSSH", "", "medium", "OpenSSH"},
		{"Dropbear", "dropbear", "2020.81", "high", "Dropbear"},
		{"libssh", "libssh", "0.9.6", "medium", "libssh"},
		{"Unknown", "SomeSSH", "", "unknown", "SomeSSH"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyBanner(tt.flavor, tt.version)
			if got.Level != tt.wantLvl {
				t.Errorf("classifyBanner(%q, %q) level = %q, want %q", tt.flavor, tt.version, got.Level, tt.wantLvl)
			}
			if got.Algorithm != tt.wantAlgo {
				t.Errorf("classifyBanner(%q, %q) algorithm = %q, want %q", tt.flavor, tt.version, got.Algorithm, tt.wantAlgo)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Integration test: mock SSH server + Scan
// ---------------------------------------------------------------------------

// TestSSHScanWithMockServer verifies that Scan correctly negotiates with a
// mock SSH server and emits findings for the negotiated algorithms. It uses
// a real TCP listener so the Scan method's dial path is exercised end-to-end.
func TestSSHScanWithMockServer(t *testing.T) {
	signer, err := generateHostKey()
	if err != nil {
		t.Fatalf("generateHostKey: %v", err)
	}

	srvCfg := &ssh.ServerConfig{
		NoClientAuth:  true,
		ServerVersion: "SSH-2.0-OpenSSH_9.1",
	}
	srvCfg.AddHostKey(signer)
	srvCfg.Config = ssh.Config{
		KeyExchanges: []string{ssh.KeyExchangeCurve25519},
		Ciphers:      []string{ssh.CipherAES128GCM},
		MACs:         []string{ssh.HMACSHA256ETM},
	}

	// Start a real TCP listener on an ephemeral port.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	serverDone := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverDone <- acceptErr
			return
		}
		sshConn, chans, reqs, srvErr := ssh.NewServerConn(conn, srvCfg)
		if srvErr != nil {
			serverDone <- srvErr
			return
		}
		go ssh.DiscardRequests(reqs)
		for range chans {
		}
		_ = sshConn
		serverDone <- nil
	}()

	mod := NewDefault()
	cfg := config.Module{Enabled: true}
	addr := listener.Addr().String()
	tgt := target.Target{
		Kind:     target.Host,
		Location: addr,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	findings, err := mod.Scan(ctx, cfg, tgt)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	// We expect at least: banner + host key + KEX + cipher (read+write) + MAC (read+write).
	if len(findings) < 4 {
		t.Errorf("expected at least 4 findings, got %d", len(findings))
	}

	// Verify that the KEX finding has the expected low risk.
	foundKEX := false
	for _, f := range findings {
		if f.QuantumRisk.Algorithm == ssh.KeyExchangeCurve25519 {
			foundKEX = true
			if f.QuantumRisk.Level != "low" {
				t.Errorf("KEX finding level = %q, want low", f.QuantumRisk.Level)
			}
		}
	}
	if !foundKEX {
		t.Error("no KEX finding for curve25519-sha256")
	}

	// Wait for the server goroutine to finish.
	if srvErr := <-serverDone; srvErr != nil {
		t.Errorf("server handshake error: %v", srvErr)
	}
}

// startMockSSHServer starts a mock SSH server on an ephemeral TCP port using
// the supplied server configuration. It returns the listener address and a
// channel that receives the server-side handshake error (nil on success).
func startMockSSHServer(t *testing.T, srvCfg *ssh.ServerConfig) (addr string, serverDone chan error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr = listener.Addr().String()
	serverDone = make(chan error, 1)

	go func() {
		defer listener.Close()
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverDone <- acceptErr
			return
		}
		sshConn, chans, reqs, srvErr := ssh.NewServerConn(conn, srvCfg)
		if srvErr != nil {
			serverDone <- srvErr
			return
		}
		go ssh.DiscardRequests(reqs)
		go func() {
			for range chans {
			}
		}()
		_ = sshConn
		serverDone <- nil
	}()

	return addr, serverDone
}

// TestSSHHandshakeWithMockServer verifies that a full SSH handshake against
// a mock server produces the expected negotiated algorithms.
func TestSSHHandshakeWithMockServer(t *testing.T) {
	signer, err := generateHostKey()
	if err != nil {
		t.Fatalf("generateHostKey: %v", err)
	}

	srvCfg := &ssh.ServerConfig{
		NoClientAuth:  true,
		ServerVersion: "SSH-2.0-OpenSSH_9.1",
	}
	srvCfg.AddHostKey(signer)
	srvCfg.Config = ssh.Config{
		KeyExchanges: []string{ssh.KeyExchangeCurve25519},
		Ciphers:      []string{ssh.CipherAES128GCM},
		MACs:         []string{ssh.HMACSHA256ETM},
	}

	addr, serverDone := startMockSSHServer(t, srvCfg)

	cliCfg := &ssh.ClientConfig{
		User:            "test",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Config:          srvCfg.Config,
		Timeout:         5 * time.Second,
	}

	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, cliCfg)
	if err != nil {
		t.Fatalf("NewClientConn: %v", err)
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		for range chans {
		}
	}()
	defer sshConn.Close()

	// Verify negotiated algorithms.
	algConn, ok := sshConn.(ssh.AlgorithmsConnMetadata)
	if !ok {
		t.Fatal("sshConn does not implement AlgorithmsConnMetadata")
	}
	algs := algConn.Algorithms()

	if algs.KeyExchange != ssh.KeyExchangeCurve25519 {
		t.Errorf("KeyExchange = %q, want %q", algs.KeyExchange, ssh.KeyExchangeCurve25519)
	}
	if algs.Read.Cipher != ssh.CipherAES128GCM {
		t.Errorf("Read.Cipher = %q, want %q", algs.Read.Cipher, ssh.CipherAES128GCM)
	}
	// Note: when an AEAD cipher (AES-GCM) is negotiated, no separate MAC
	// is used — the AEAD cipher provides its own authentication. So
	// Read.MAC may be empty in that case.
	if algs.Read.MAC != "" && algs.Read.MAC != ssh.HMACSHA256ETM {
		t.Errorf("Read.MAC = %q, want %q or empty (AEAD)", algs.Read.MAC, ssh.HMACSHA256ETM)
	}

	// Verify our classification functions agree with the negotiated values.
	kexRisk := classifyKEX(algs.KeyExchange)
	if kexRisk.Level != "low" {
		t.Errorf("classifyKEX(%q) level = %q, want low", algs.KeyExchange, kexRisk.Level)
	}
	cipherRisk := classifyCipher(algs.Read.Cipher)
	if cipherRisk.Level != "low" {
		t.Errorf("classifyCipher(%q) level = %q, want low", algs.Read.Cipher, cipherRisk.Level)
	}

	// Wait for the server goroutine to finish.
	if srvErr := <-serverDone; srvErr != nil {
		t.Errorf("server handshake error: %v", srvErr)
	}
}

// TestSSHHandshakeWithWeakAlgorithms verifies that the classification
// functions correctly flag weak algorithms negotiated by a mock server.
func TestSSHHandshakeWithWeakAlgorithms(t *testing.T) {
	signer, err := generateHostKey()
	if err != nil {
		t.Fatalf("generateHostKey: %v", err)
	}

	srvCfg := &ssh.ServerConfig{
		NoClientAuth:  true,
		ServerVersion: "SSH-2.0-OpenSSH_7.4",
	}
	srvCfg.AddHostKey(signer)
	srvCfg.Config = ssh.Config{
		KeyExchanges: []string{ssh.InsecureKeyExchangeDH14SHA1},
		Ciphers:      []string{ssh.InsecureCipherAES128CBC},
		MACs:         []string{ssh.HMACSHA1},
	}

	addr, serverDone := startMockSSHServer(t, srvCfg)

	cliCfg := &ssh.ClientConfig{
		User:            "test",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Config:          srvCfg.Config,
		Timeout:         5 * time.Second,
	}

	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, cliCfg)
	if err != nil {
		t.Fatalf("NewClientConn: %v", err)
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		for range chans {
		}
	}()
	defer sshConn.Close()

	algConn, ok := sshConn.(ssh.AlgorithmsConnMetadata)
	if !ok {
		t.Fatal("sshConn does not implement AlgorithmsConnMetadata")
	}
	algs := algConn.Algorithms()

	// Verify weak algorithms are flagged correctly.
	kexRisk := classifyKEX(algs.KeyExchange)
	if kexRisk.Level != "high" {
		t.Errorf("classifyKEX(%q) level = %q, want high", algs.KeyExchange, kexRisk.Level)
	}
	cipherRisk := classifyCipher(algs.Read.Cipher)
	if cipherRisk.Level != "high" {
		t.Errorf("classifyCipher(%q) level = %q, want high", algs.Read.Cipher, cipherRisk.Level)
	}
	macRisk := classifyMAC(algs.Read.MAC)
	if macRisk.Level != "high" {
		t.Errorf("classifyMAC(%q) level = %q, want high", algs.Read.MAC, macRisk.Level)
	}

	if srvErr := <-serverDone; srvErr != nil {
		t.Errorf("server handshake error: %v", srvErr)
	}
}

// TestSSHScanDisabled verifies that a disabled module returns no findings.
func TestSSHScanDisabled(t *testing.T) {
	mod := NewDefault()
	cfg := config.Module{Enabled: false}
	tgt := target.Target{Kind: target.Host, Location: "example.com:22"}

	findings, err := mod.Scan(nil, cfg, tgt)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings for disabled module, got %d", len(findings))
	}
}

// TestSSHScanConnectionError verifies that a connection failure produces
// an error finding rather than a hard error.
func TestSSHScanConnectionError(t *testing.T) {
	mod := NewDefault()
	cfg := config.Module{Enabled: true}
	// Port 1 on localhost is almost certainly closed.
	tgt := target.Target{Kind: target.Host, Location: "127.0.0.1:1"}

	findings, err := mod.Scan(context.Background(), cfg, tgt)
	if err != nil {
		t.Fatalf("Scan should not return error, got: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("expected at least one error finding")
	}
	if findings[0].Asset.Metadata["error"] == "" {
		t.Error("expected error metadata on finding")
	}
}

// TestNewDefault verifies the canonical module name.
func TestNewDefault(t *testing.T) {
	mod := NewDefault()
	if mod.Name() != "ssh" {
		t.Errorf("Name() = %q, want %q", mod.Name(), "ssh")
	}
	kinds := mod.TargetKinds()
	if len(kinds) != 1 || kinds[0] != target.Host {
		t.Errorf("TargetKinds() = %v, want [Host]", kinds)
	}
}
