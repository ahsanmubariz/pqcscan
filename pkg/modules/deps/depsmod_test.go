package deps

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/crypto"
	"github.com/pqc-assessment/pqcscan/pkg/model"
	"github.com/pqc-assessment/pqcscan/pkg/target"
)

// loadFixture reads a test fixture file from the project-root testdata/deps/ dir.
func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	path := filepath.Join("..", "..", "..", "testdata", "deps", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return data
}

// writeFixtureTemp writes data to a temp directory and returns the path.
func writeFixtureTemp(t *testing.T, name string, data []byte) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write fixture %s: %v", name, err)
	}
	return dir
}

func TestDepsGoSum(t *testing.T) {
	data := loadFixture(t, "go.sum")

	m := NewDefault()
	cfg := config.Module{Enabled: true}
	dir := writeFixtureTemp(t, "go.sum", data)
	tgt := target.Target{Kind: target.Filesystem, Location: dir}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	findings, err := m.Scan(ctx, cfg, tgt)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	if len(findings) == 0 {
		t.Fatal("expected at least one finding from go.sum, got zero")
	}

	// Verify all findings have the expected module name and asset type.
	for _, f := range findings {
		if f.Module != "deps" {
			t.Errorf("finding module: got %q, want %q", f.Module, "deps")
		}
		if f.Asset.Type != "dependency" {
			t.Errorf("finding asset type: got %q, want %q", f.Asset.Type, "dependency")
		}
		if !strings.HasPrefix(f.ID, "deps:go.sum:library:") {
			t.Errorf("finding ID %q missing expected prefix", f.ID)
		}
	}

	// Verify golang.org/x/crypto is recognised with classical-only readiness.
	foundCrypto := false
	for _, f := range findings {
		if strings.Contains(f.Asset.Location, "golang.org/x/crypto") {
			foundCrypto = true
			if f.Asset.Metadata["pqc_readiness"] != "classical-only" {
				t.Errorf("golang.org/x/crypto readiness: got %q, want classical-only", f.Asset.Metadata["pqc_readiness"])
			}
			if f.Asset.Metadata["version"] != "v0.14.0" {
				t.Errorf("golang.org/x/crypto version: got %q, want v0.14.0", f.Asset.Metadata["version"])
			}
		}
	}
	if !foundCrypto {
		t.Error("golang.org/x/crypto not found in findings")
	}

	// Verify gorilla/mux is unknown (not in catalog).
	foundMux := false
	for _, f := range findings {
		if strings.Contains(f.Asset.Location, "gorilla/mux") {
			foundMux = true
			if f.Asset.Metadata["pqc_readiness"] != "" {
				t.Errorf("gorilla/mux should have empty readiness metadata for unknown, got %q", f.Asset.Metadata["pqc_readiness"])
			}
			if !strings.Contains(f.Title, "Unknown PQC readiness") {
				t.Errorf("gorilla/mux title should indicate unknown readiness, got %q", f.Title)
			}
		}
	}
	if !foundMux {
		t.Error("gorilla/mux not found in findings")
	}
}

func TestDepsNpmLock(t *testing.T) {
	data := loadFixture(t, "package-lock.json")

	m := NewDefault()
	cfg := config.Module{Enabled: true}
	dir := writeFixtureTemp(t, "package-lock.json", data)
	tgt := target.Target{Kind: target.Filesystem, Location: dir}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	findings, err := m.Scan(ctx, cfg, tgt)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	if len(findings) == 0 {
		t.Fatal("expected at least one finding from package-lock.json, got zero")
	}

	// Verify all findings share the deps module name.
	for _, f := range findings {
		if f.Module != "deps" {
			t.Errorf("finding module: got %q, want %q", f.Module, "deps")
		}
	}

	// Verify jsonwebtoken is present and marked as unknown (not in catalog).
	foundJWT := false
	for _, f := range findings {
		if strings.Contains(f.Asset.Location, "jsonwebtoken") {
			foundJWT = true
			if f.Asset.Metadata["manifest"] != "package-lock.json" {
				t.Errorf("jsonwebtoken manifest: got %q, want package-lock.json", f.Asset.Metadata["manifest"])
			}
		}
	}
	if !foundJWT {
		t.Error("jsonwebtoken not found in findings")
	}

	// Verify node-forge is in the catalog as classical-only (known readiness).
	foundForge := false
	for _, f := range findings {
		if strings.Contains(f.Asset.Location, "node-forge") {
			foundForge = true
			if !strings.Contains(f.Title, "classical-only") {
				t.Errorf("node-forge should be classical-only, got: %s", f.Title)
			}
		}
	}
	if !foundForge {
		t.Error("node-forge not found in findings")
	}

	// Check that all findings have proper IDs.
	for _, f := range findings {
		if !strings.HasPrefix(f.ID, "deps:package-lock.json:library:") {
			t.Errorf("unexpected finding ID prefix: %q", f.ID)
		}
	}
}

func TestDepsCatalogMapping(t *testing.T) {
	tests := []struct {
		name             string
		libraryName      string
		expectedLevel    crypto.PQCReadiness
		expectedRisk     string
		expectedSeverity model.Severity
	}{
		{
			name:             "liboqs is pqc-native",
			libraryName:      "liboqs",
			expectedLevel:    crypto.PQCNative,
			expectedRisk:     "low",
			expectedSeverity: model.SeverityInfo,
		},
		{
			name:             "openssl is classical-only",
			libraryName:      "openssl",
			expectedLevel:    crypto.ClassicalOnly,
			expectedRisk:     "high",
			expectedSeverity: model.SeverityHigh,
		},
		{
			name:             "pycryptodome is classical-only",
			libraryName:      "pycryptodome",
			expectedLevel:    crypto.ClassicalOnly,
			expectedRisk:     "high",
			expectedSeverity: model.SeverityHigh,
		},
		{
			name:             "tink is hybrid",
			libraryName:      "tink",
			expectedLevel:    crypto.Hybrid,
			expectedRisk:     "medium",
			expectedSeverity: model.SeverityLow,
		},
		{
			name:             "oqs-provider is pqc-native",
			libraryName:      "oqs-provider",
			expectedLevel:    crypto.PQCNative,
			expectedRisk:     "low",
			expectedSeverity: model.SeverityInfo,
		},
		{
			name:             "bouncycastle-pqc is pqc-native",
			libraryName:      "bouncycastle-pqc",
			expectedLevel:    crypto.PQCNative,
			expectedRisk:     "low",
			expectedSeverity: model.SeverityInfo,
		},
		{
			name:             "openssl3 is hybrid",
			libraryName:      "openssl3",
			expectedLevel:    crypto.Hybrid,
			expectedRisk:     "medium",
			expectedSeverity: model.SeverityLow,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lib, ok := crypto.Lookup(tt.libraryName)
			if !ok {
				t.Fatalf("library %q not found in catalog", tt.libraryName)
			}
			if lib.PQCReadiness != tt.expectedLevel {
				t.Errorf("PQCReadiness: got %q, want %q", lib.PQCReadiness, tt.expectedLevel)
			}

			// Verify the severity mapping is consistent.
			gotSeverity := crypto.ToSeverity(lib.PQCReadiness)
			if gotSeverity != tt.expectedSeverity {
				t.Errorf("severity: got %q, want %q", gotSeverity, tt.expectedSeverity)
			}

			gotRisk := crypto.ToRiskLevel(lib.PQCReadiness)
			if gotRisk != tt.expectedRisk {
				t.Errorf("risk level: got %q, want %q", gotRisk, tt.expectedRisk)
			}
		})
	}
}

func TestDepsRequirementsTxt(t *testing.T) {
	data := loadFixture(t, "requirements.txt")

	m := NewDefault()
	cfg := config.Module{Enabled: true}
	dir := writeFixtureTemp(t, "requirements.txt", data)
	tgt := target.Target{Kind: target.Filesystem, Location: dir}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	findings, err := m.Scan(ctx, cfg, tgt)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	if len(findings) == 0 {
		t.Fatal("expected at least one finding from requirements.txt, got zero")
	}

	// Verify pycryptodome is found as classical-only.
	foundPycryptodome := false
	for _, f := range findings {
		if strings.Contains(f.Asset.Location, "pycryptodome") {
			foundPycryptodome = true
			if f.Asset.Metadata["pqc_readiness"] != "classical-only" {
				t.Errorf("pycryptodome readiness: got %q, want classical-only", f.Asset.Metadata["pqc_readiness"])
			}
		}
	}
	if !foundPycryptodome {
		t.Error("pycryptodome not found in findings")
	}
}

func TestDepsDisabledNoFindings(t *testing.T) {
	data := loadFixture(t, "go.sum")

	m := NewDefault()
	cfg := config.Module{Enabled: false}
	dir := writeFixtureTemp(t, "go.sum", data)
	tgt := target.Target{Kind: target.Filesystem, Location: dir}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	findings, err := m.Scan(ctx, cfg, tgt)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	if findings != nil {
		t.Errorf("expected nil findings for disabled module, got %d", len(findings))
	}
}

func TestDepsEmptyManifest(t *testing.T) {
	m := NewDefault()
	cfg := config.Module{Enabled: true}
	dir := t.TempDir()

	// Create an empty go.sum.
	if err := os.WriteFile(filepath.Join(dir, "go.sum"), []byte(""), 0o644); err != nil {
		t.Fatalf("write empty go.sum: %v", err)
	}
	tgt := target.Target{Kind: target.Filesystem, Location: dir}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	findings, err := m.Scan(ctx, cfg, tgt)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings for empty go.sum, got %d", len(findings))
	}
}

func TestParsePomXML(t *testing.T) {
	data := []byte(`<project>
  <dependencies>
    <dependency>
      <artifactId>bcprov-jdk15on</artifactId>
      <version>1.70</version>
    </dependency>
    <dependency>
      <artifactId>liboqs-java</artifactId>
      <version>1.0</version>
    </dependency>
  </dependencies>
</project>`)

	deps, err := parsePomXML(data)
	if err != nil {
		t.Fatalf("parsePomXML: %v", err)
	}
	if len(deps) != 2 {
		t.Fatalf("expected 2 deps, got %d", len(deps))
	}

	sort.Slice(deps, func(i, j int) bool { return deps[i].Name < deps[j].Name })

	if deps[0].Name != "bcprov-jdk15on" {
		t.Errorf("dep[0] name: got %q, want bcprov-jdk15on", deps[0].Name)
	}
	// bcprov is not in the classical catalog specifically (it's bouncycastle),
	// but the lock file parser just extracts names; lookup will handle it.
	if deps[1].Name != "liboqs-java" {
		t.Errorf("dep[1] name: got %q, want liboqs-java", deps[1].Name)
	}
	if deps[1].Version != "1.0" {
		t.Errorf("dep[1] version: got %q, want 1.0", deps[1].Version)
	}
}

func TestParseGemfileLock(t *testing.T) {
	data := []byte(`GEM
  remote: https://rubygems.org/
  specs:
    openssl (3.1.0)
    bcrypt (3.1.7)
    ruby-oqc (0.1.0)

PLATFORMS
  ruby

DEPENDENCIES
  openssl
  bcrypt
`)

	deps, err := parseGemfileLock(data)
	if err != nil {
		t.Fatalf("parseGemfileLock: %v", err)
	}

	// Should find openssl, bcrypt entries at 4-space indent.
	found := make(map[string]string)
	for _, d := range deps {
		found[d.Name] = d.Version
	}

	if v, ok := found["openssl"]; !ok {
		t.Error("openssl not found in Gemfile.lock findings")
	} else if v != "3.1.0" {
		t.Errorf("openssl version: got %q, want 3.1.0", v)
	}

	_, hasBCrypt := found["bcrypt"]
	if !hasBCrypt {
		t.Error("bcrypt not found in Gemfile.lock findings")
	}
}

func TestParseCargoLock(t *testing.T) {
	data := []byte(`[[package]]
name = "openssl"
version = "0.10.60"
source = "https://github.com/sfackler/rust-openssl"

[[package]]
name = "ring"
version = "0.17.0"
source = "https://github.com/briansmith/ring"

[[package]]
name = "oqs-sys"
version = "0.9.0"
source = "https://github.com/open-quantum-safe/liboqs-rust"
`)

	deps, err := parseCargoLock(data)
	if err != nil {
		t.Fatalf("parseCargoLock: %v", err)
	}
	if len(deps) != 3 {
		t.Fatalf("expected 3 deps, got %d", len(deps))
	}

	sort.Slice(deps, func(i, j int) bool { return deps[i].Name < deps[j].Name })

	// Sorted alphabetically: openssl, oqs-sys, ring.
	if deps[0].Name != "openssl" || deps[0].Version != "0.10.60" {
		t.Errorf("dep[0]: got %s@%s, want openssl@0.10.60", deps[0].Name, deps[0].Version)
	}
	if deps[1].Name != "oqs-sys" || deps[1].Version != "0.9.0" {
		t.Errorf("dep[1]: got %s@%s, want oqs-sys@0.9.0", deps[1].Name, deps[1].Version)
	}
	if deps[2].Name != "ring" || deps[2].Version != "0.17.0" {
		t.Errorf("dep[2]: got %s@%s, want ring@0.17.0", deps[2].Name, deps[2].Version)
	}
}

func TestManifestParsingNoError(t *testing.T) {
	// Test that valid all manifests parse without producing parse error findings.
	fixtures := []struct {
		name string
		data []byte
	}{
		{
			name: "go.sum",
			data: loadFixture(t, "go.sum"),
		},
		{
			name: "package-lock.json",
			data: loadFixture(t, "package-lock.json"),
		},
		{
			name: "requirements.txt",
			data: loadFixture(t, "requirements.txt"),
		},
	}

	m := NewDefault()
	cfg := config.Module{Enabled: true}

	for _, fix := range fixtures {
		t.Run(fix.name, func(t *testing.T) {
			dir := writeFixtureTemp(t, fix.name, fix.data)
			tgt := target.Target{Kind: target.Filesystem, Location: dir}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			findings, err := m.Scan(ctx, cfg, tgt)
			if err != nil {
				t.Fatalf("Scan returned error for %s: %v", fix.name, err)
			}

			for _, f := range findings {
				if strings.Contains(f.ID, ":parse_error") {
					t.Errorf("unexpected parse error finding for %s: %v", fix.name, f.Description)
				}
			}
		})
	}
}

// Sanity check: ensure Catalog has entries and package compiles.
func TestCatalogNonEmpty(t *testing.T) {
	if len(crypto.Catalog) == 0 {
		t.Fatal("crypto.Catalog is empty")
	}

	// Verify the known levels are used (unknown is the default for missing
	// entries, so it may not appear in the catalog itself).
	levels := make(map[crypto.PQCReadiness]bool)
	for _, lib := range crypto.Catalog {
		levels[lib.PQCReadiness] = true
	}

	for _, level := range []crypto.PQCReadiness{crypto.ClassicalOnly, crypto.Hybrid, crypto.PQCNative} {
		if !levels[level] {
			t.Errorf("no catalog entries with readiness level %q", level)
		}
	}
}

// Verify dependency manifest scanning emits JSON-serialisable findings (so
// downstream consumers like the report generator work).
func TestFindingJSONRoundTrip(t *testing.T) {
	data := loadFixture(t, "go.sum")
	m := NewDefault()
	cfg := config.Module{Enabled: true}
	dir := writeFixtureTemp(t, "go.sum", data)
	tgt := target.Target{Kind: target.Filesystem, Location: dir}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	findings, err := m.Scan(ctx, cfg, tgt)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	if len(findings) == 0 {
		t.Fatal("no findings produced")
	}

	data2, err := json.Marshal(findings[0])
	if err != nil {
		t.Fatalf("marshal finding: %v", err)
	}

	var roundTripped model.Finding
	if err := json.Unmarshal(data2, &roundTripped); err != nil {
		t.Fatalf("unmarshal finding: %v", err)
	}

	if roundTripped.ID != findings[0].ID {
		t.Errorf("ID round-trip: got %q, want %q", roundTripped.ID, findings[0].ID)
	}
	if roundTripped.Module != findings[0].Module {
		t.Errorf("Module round-trip: got %q, want %q", roundTripped.Module, findings[0].Module)
	}
}
