// Package binary implements Module for compiled binary analysis. It detects
// ELF, Mach-O, and PE binary formats from magic bytes and reads symbol or
// import tables via debug/elf, debug/macho, and debug/pe. Discovered symbols
// are matched against the crypto library catalog to classify PQC readiness.
package binary

import (
	"context"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/crypto"
	"github.com/pqc-assessment/pqcscan/pkg/model"
	"github.com/pqc-assessment/pqcscan/pkg/scanner"
	"github.com/pqc-assessment/pqcscan/pkg/target"
)

// cryptoSymbolSubstrings are substrings that, when present in a symbol or
// import name, indicate the binary likely links cryptographic functionality.
var cryptoSymbolSubstrings = []string{
	"RSA", "ECDSA", "ECDH", "AES", "SHA",
	"OpenSSL", "libcrypto", "libssl", "bcrypt", "ncrypt",
	"Crypt", "Encrypt", "Decrypt", "Digest", "Cipher",
	"crypto", "tls.", "x509", "certificate",
}

// cryptoDLLSubstrings are DLL/module names commonly used to link crypto.
var cryptoDLLSubstrings = []string{
	"libcrypto", "libssl", "bcrypt", "ncrypt", "ssleay32",
	"libeay32", "crypt32", "schannel", "openssl",
}

// Module implements scanner.Module for compiled binary analysis.
type Module struct {
	name string
}

// NewDefault returns a Module with the canonical name "binary".
func NewDefault() *Module {
	return &Module{name: "binary"}
}

func (m *Module) Name() string               { return m.name }
func (m *Module) TargetKinds() []target.Kind { return []target.Kind{target.Filesystem} }

// Scan reads the binary at target.Location, detects its format from magic
// bytes, extracts symbols or imports, and emits a Finding per matched crypto
// library. If no crypto symbols are found, a single finding with Risk=Unknown
// is emitted recommending manual review. A wildcard match on crypto symbols
// would normally require manual inspection; the unknown-effort case is handled
// by the "no match" branch.
func (m *Module) Scan(ctx context.Context, cfg config.Module, t target.Target) ([]model.Finding, error) {
	if !cfg.Enabled {
		return nil, nil
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	data, err := os.ReadFile(t.Location)
	if err != nil {
		return nil, fmt.Errorf("read binary %q: %w", t.Location, err)
	}

	format := detectBinaryFormat(data)
	switch format {

	case formatELF:
		return m.scanELF(ctx, t.Location, data)
	case formatMachO:
		return m.scanMachO(ctx, t.Location, data)
	case formatPE:
		return m.scanPE(ctx, t.Location, data)
	default:
		return []model.Finding{manualReviewFinding(m.name, t.Location, "unknown", "Binary format not recognised; manual review required to determine cryptographic usage.")}, nil
	}
}

// Binary format identifiers returned by detectBinaryFormat.
type binFormat int

const (
	formatUnknown binFormat = iota
	formatELF
	formatMachO
	formatPE
)

// detectBinaryFormat inspects the magic bytes of data and returns the
// identified binary format. Returns formatUnknown when no supported magic
// is recognized.
func detectBinaryFormat(data []byte) binFormat {
	if len(data) < 4 {
		// PE only needs 2 bytes; ELF and Mach-O need 4.
		if len(data) >= 2 && data[0] == 'M' && data[1] == 'Z' {
			return formatPE
		}
		return formatUnknown
	}

	// ELF: 0x7f 'E' 'L' 'F'
	if data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F' {
		return formatELF
	}

	// Mach-O 32-bit big-endian: 0xfeedface
	// Mach-O 64-bit big-endian: 0xfeedfacf
	// Mach-O 32-bit little-endian: 0xcefaedfe
	// Mach-O 64-bit little-endian: 0xcffaedfe
	if data[0] == 0xfe && data[1] == 0xed && data[2] == 0xfa && (data[3] == 0xce || data[3] == 0xcf) {
		return formatMachO
	}
	if (data[0] == 0xce || data[0] == 0xcf) && data[1] == 0xfa && data[2] == 0xed && data[3] == 0xfe {
		return formatMachO
	}

	// PE: first 2 bytes "MZ"
	if data[0] == 'M' && data[1] == 'Z' {
		return formatPE
	}

	return formatUnknown
}

// scanELF opens the file at path as an ELF binary, reads the symbol table,
// and matches each symbol against the crypto symbol catalog. A finding is
// emitted per matched catalog library; if nothing matched, a manual-review
// finding is returned.
func (m *Module) scanELF(ctx context.Context, path string, _ []byte) ([]model.Finding, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	f, err := elf.Open(path)
	if err != nil {
		return []model.Finding{parseErrorFinding(m.name, path, "elf", err.Error())}, nil
	}
	defer f.Close()

	symbols, err := f.Symbols()
	if err != nil {
		// No symbol table is not fatal; emit unknown finding.
		return []model.Finding{manualReviewFinding(m.name, path, "elf", "ELF binary lacks a symbol table; manual review required.")}, nil
	}

	matched := matchSymbols(m.name, symbols)
	if len(matched) == 0 {
		return []model.Finding{manualReviewFinding(m.name, path, "elf", "No recognised cryptographic symbols found; manual review recommended.")}, nil
	}
	return matched, nil
}

// matchSymbols iterates over ELF symbols and emits a Finding for each symbol
// matching a crypto-related substring whose name is present in the catalog.
// Symbols not in the catalog but crypto-related still produce a finding with
// Risk=Unknown for analyst review. A dedup set prevents duplicate findings
// when multiple symbols resolve to the same catalog entry.
func (m *Module) scanMachO(ctx context.Context, path string, _ []byte) ([]model.Finding, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	f, err := macho.Open(path)
	if err != nil {
		return []model.Finding{parseErrorFinding(m.name, path, "macho", err.Error())}, nil
	}
	defer f.Close()

	var syms []macho.Symbol
	if f.Symtab != nil {
		syms = f.Symtab.Syms
	}

	matched := matchMachOSymbols(m.name, syms)
	if len(matched) == 0 {
		return []model.Finding{manualReviewFinding(m.name, path, "macho", "No recognised cryptographic symbols found; manual review recommended.")}, nil
	}
	return matched, nil
}

// scanPE opens the file as a PE binary, reads its import table, and emits a
// finding per imported cryptographic DLL. If no crypto DLLs are referenced
// a manual-review finding is returned.
func (m *Module) scanPE(ctx context.Context, path string, _ []byte) ([]model.Finding, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	f, err := pe.Open(path)
	if err != nil {
		return []model.Finding{parseErrorFinding(m.name, path, "pe", err.Error())}, nil
	}
	defer f.Close()

	var imports []string
	if f.OptionalHeader != nil {
		// Use ImportedLibraries() to get the simple names of all DLLs
		// the binary imports.
		imports, err = f.ImportedLibraries()
		if err != nil {
			return []model.Finding{manualReviewFinding(m.name, path, "pe", "PE binary could not enumerate imported libraries; manual review required.")}, nil
		}
	}

	matched := matchImports(m.name, imports)
	if len(matched) == 0 {
		return []model.Finding{manualReviewFinding(m.name, path, "pe", "No recognised cryptographic imports found; manual review recommended.")}, nil
	}
	return matched, nil
}

// symbolEntry is the subset of the ELF/macho symbol we need for matching.
type symbolEntry struct {
	Name string
}

// matchSymbols iterates over ELF symbols and emits one Finding per matched
// crypto-related symbol. A dedup set keyed on the matched catalog name
// (or the symbol name itself for unknowns) prevents duplicate findings.
func matchSymbols(moduleName string, symbols []elf.Symbol) []model.Finding {
	seen := make(map[string]struct{})
	var findings []model.Finding
	for _, sym := range symbols {
		if sym.Name == "" {
			continue
		}
		candidates := cryptoSymbolCandidates(sym.Name)
		for _, cand := range candidates {
			if _, ok := seen[cand]; ok {
				continue
			}
			seen[cand] = struct{}{}
			findings = append(findings, symbolFinding(moduleName, "elf", sym.Name, cand))
		}
	}
	return findings
}

// matchMachOSymbols iterates over Mach-O symbols and emits crypto findings.
func matchMachOSymbols(moduleName string, symbols []macho.Symbol) []model.Finding {
	seen := make(map[string]struct{})
	var findings []model.Finding
	for _, sym := range symbols {
		if sym.Name == "" {
			continue
		}
		candidates := cryptoSymbolCandidates(sym.Name)
		for _, cand := range candidates {
			if _, ok := seen[cand]; ok {
				continue
			}
			seen[cand] = struct{}{}
			findings = append(findings, symbolFinding(moduleName, "macho", sym.Name, cand))
		}
	}
	return findings
}

// matchImports emits a Finding per imported DLL matching a crypto DLL name.
func matchImports(moduleName string, imports []string) []model.Finding {
	seen := make(map[string]struct{})
	var findings []model.Finding
	for _, dll := range imports {
		lower := strings.ToLower(dll)
		matched := false
		for _, marker := range cryptoDLLSubstrings {
			if strings.Contains(lower, strings.ToLower(marker)) {
				matched = true
				if _, ok := seen[marker]; !ok {
					seen[marker] = struct{}{}
					findings = append(findings, importFinding(moduleName, dll, marker))
				}
				break
			}
		}
		if !matched {
			// Unknown DLL: skip in import matching, because most DLLs are
			// unrelated and would drown findings noise. Only emit if the
			// name itself is crypto-related as a substring.
			if isCryptoRelated(lower) {
				if _, ok := seen[lower]; !ok {
					seen[lower] = struct{}{}
					findings = append(findings, importFinding(moduleName, dll, dll))
				}
			}
		}
	}
	return findings
}

// cryptoSymbolCandidates returns catalog keys whose corresponding substring
// is found in symName, plus a fallback for crypto-related but uncatalogued
// symbols.
func cryptoSymbolCandidates(symName string) []string {
	var matches []string
	substrings := []string{
		"RSA", "ECDSA", "ECDH", "Ed25519", "X25519",
		"AES", "SHA256", "SHA512", "SHA1", "SHA-",
		"OpenSSL", "libcrypto", "libssl",
	}
	for _, sub := range substrings {
		if strings.Contains(symName, sub) {
			key := catalogKeyFromSubstring(sub)
			if key != "" {
				matches = append(matches, key)
			} else {
				// Cryptographic but not in catalog: use the symbol name.
				matches = append(matches, "symbol:"+symName)
			}
		}
	}
	if strings.Contains(symName, "golang.org/x/crypto/ssh") && !containsKey(matches, "golang.org/x/crypto/ssh") {
		matches = append(matches, "golang.org/x/crypto/ssh")
	}
	if strings.Contains(symName, "crypto/rsa") && !containsKey(matches, "crypto/rsa") {
		matches = append(matches, "crypto/rsa")
	}
	if strings.Contains(symName, "crypto/sha256") && !containsKey(matches, "crypto/sha256") {
		matches = append(matches, "crypto/sha256")
	}
	return matches
}

// containsKey reports whether slice contains s.
func containsKey(slice []string, s string) bool {
	for _, v := range slice {
		if v == s {
			return true
		}
	}
	return false
}

// catalogKeyFromSubstring maps a crypto-related substring to a catalog key.
func catalogKeyFromSubstring(sub string) string {
	switch sub {
	case "OpenSSL":
		return "openssl"
	case "libcrypto", "libssl":
		return "openssl"
	case "crypto/rsa":
		return "crypto/rsa"
	case "golang.org/x/crypto/ssh":
		return "golang.org/x/crypto/ssh"
	case "crypto/sha256":
		return "crypto/sha256"
	case "AES", "SHA256", "SHA512", "SHA1", "SHA-":
		// No individual AES/SHA catalog entries; map broad SHA to sha256.
		if sub == "SHA256" || sub == "SHA-" {
			return "crypto/sha256"
		}
		return ""
	default:
		return ""
	}
}

// symbolFinding produces a single Finding for a matched ELF/Mach-O symbol.
// If the candidate catalog name is present in the catalog, use the catalog
// metadata; otherwise emit a manual-review finding.
func symbolFinding(moduleName, format, symbolMatch, candidate string) model.Finding {
	lib, known := crypto.Lookup(candidate)
	if known {
		return model.Finding{
			ID:     fmt.Sprintf("%s:%s:symbol:%s", moduleName, format, candidate),
			Module: moduleName,
			Asset: model.Asset{
				Type:     "binary-symbol",
				Location: symbolMatch,
				Metadata: map[string]string{
					"binary_format": format,
					"catalog_name":  lib.Name,
					"pqc_readiness": string(lib.PQCReadiness),
				},
			},
			Severity:    readinessToSeverity(lib.PQCReadiness),
			Title:       fmt.Sprintf("%s PQC readiness: %s", lib.PQCReadiness, candidate),
			Description: lib.Notes,
			QuantumRisk: model.QuantumRisk{
				Level:  readinessToRiskLevel(lib.PQCReadiness),
				Reason: lib.Notes,
			},
			Recommendations: readinessToRecommendations(lib.PQCReadiness, candidate),
			DiscoveredAt:    time.Now().UTC(),
		}
	}

	// Cryptographic symbol not in catalog -- emit unknown-risk finding.
	return model.Finding{
		ID:     fmt.Sprintf("%s:%s:symbol:%s", moduleName, format, candidate),
		Module: moduleName,
		Asset: model.Asset{
			Type:     "binary-symbol",
			Location: symbolMatch,
			Metadata: map[string]string{
				"binary_format": format,
			},
		},
		Severity:    model.SeverityMedium,
		Title:       fmt.Sprintf("Unknown PQC readiness for crypto symbol: %s", symbolMatch),
		Description: fmt.Sprintf("Symbol %q in %s binary matches no catalog entry; manual review required.", symbolMatch, format),
		QuantumRisk: model.QuantumRisk{
			Level:  "unknown",
			Reason: "Symbol is cryptographic but not present in PQC readiness catalog.",
		},
		Recommendations: []model.Recommendation{
			{
				Title:       "Review symbol manually",
				Description: fmt.Sprintf("Determine whether symbol %s relies on classical or post-quantum cryptography.", symbolMatch),
				Action:      "review",
			},
		},
		DiscoveredAt: time.Now().UTC(),
	}
}

// importFinding produces a Finding for a matched PE import DLL.
func importFinding(moduleName, dllName, candidate string) model.Finding {
	lib, known := crypto.Lookup(candidate)
	if known {
		return model.Finding{
			ID:     fmt.Sprintf("%s:pe:import:%s", moduleName, dllName),
			Module: moduleName,
			Asset: model.Asset{
				Type:     "binary-import",
				Location: dllName,
				Metadata: map[string]string{
					"pqc_readiness": string(lib.PQCReadiness),
					"catalog_name":  lib.Name,
				},
			},
			Severity:    readinessToSeverity(lib.PQCReadiness),
			Title:       fmt.Sprintf("%s PQC readiness: %s", lib.PQCReadiness, dllName),
			Description: lib.Notes,
			QuantumRisk: model.QuantumRisk{
				Level:  readinessToRiskLevel(lib.PQCReadiness),
				Reason: lib.Notes,
			},
			Recommendations: readinessToRecommendations(lib.PQCReadiness, dllName),
			DiscoveredAt:    time.Now().UTC(),
		}
	}

	return model.Finding{
		ID:     fmt.Sprintf("%s:pe:import:%s", moduleName, dllName),
		Module: moduleName,
		Asset: model.Asset{
			Type:     "binary-import",
			Location: dllName,
		},
		Severity:    model.SeverityMedium,
		Title:       fmt.Sprintf("Unknown PQC readiness for crypto import: %s", dllName),
		Description: fmt.Sprintf("Import %q matches no catalog entry; manual review required.", dllName),
		QuantumRisk: model.QuantumRisk{
			Level:  "unknown",
			Reason: "Imported library is cryptographic but not present in PQC readiness catalog.",
		},
		Recommendations: []model.Recommendation{
			{
				Title:       "Review import manually",
				Description: fmt.Sprintf("Determine whether %s relies on classical or post-quantum cryptography.", dllName),
				Action:      "review",
			},
		},
		DiscoveredAt: time.Now().UTC(),
	}
}

// manualReviewFinding emits an "unknown" finding indicating the binary could
// not be classified and requires manual review.
func manualReviewFinding(moduleName, path, format, reason string) model.Finding {
	return model.Finding{
		ID:     fmt.Sprintf("%s:%s:unknown", moduleName, format),
		Module: moduleName,
		Asset: model.Asset{
			Type:     "binary",
			Location: path,
			Metadata: map[string]string{
				"binary_format": format,
			},
		},
		Severity:    model.SeverityMedium,
		Title:       fmt.Sprintf("Binary format %q — manual review required", format),
		Description: reason,
		QuantumRisk: model.QuantumRisk{
			Level:  "unknown",
			Reason: reason,
		},
		Recommendations: []model.Recommendation{
			{
				Title:       "Review binary manually",
				Description: "This binary's cryptographic usage could not be automatically determined. Inspect symbols or imports manually.",
				Action:      "review",
			},
		},
		DiscoveredAt: time.Now().UTC(),
	}
}

// parseErrorFinding emits an informational finding when a binary file could
// not be parsed.
func parseErrorFinding(moduleName, path, format, reason string) model.Finding {
	return model.Finding{
		ID:     fmt.Sprintf("%s:%s:parse_error", moduleName, format),
		Module: moduleName,
		Asset: model.Asset{
			Type:     "binary",
			Location: path,
			Metadata: map[string]string{
				"binary_format": format,
			},
		},
		Severity:    model.SeverityLow,
		Title:       fmt.Sprintf("Failed to parse %s binary", format),
		Description: reason,
		QuantumRisk: model.QuantumRisk{
			Level:  "unknown",
			Reason: reason,
		},
		DiscoveredAt: time.Now().UTC(),
	}
}

// readinessQCReadiness to a finding severity.
func readinessToSeverity(r crypto.PQCReadiness) model.Severity {
	switch r {
	case crypto.PQCNative:
		return model.SeverityInfo
	case crypto.Hybrid:
		return model.SeverityLow
	case crypto.ClassicalOnly:
		return model.SeverityHigh
	default:
		return model.SeverityMedium
	}
}

// readinessToRiskLevel maps PQCReadiness to a quantum risk level string.
func readinessToRiskLevel(r crypto.PQCReadiness) string {
	switch r {
	case crypto.PQCNative:
		return "low"
	case crypto.Hybrid:
		return "medium"
	case crypto.ClassicalOnly:
		return "high"
	default:
		return "unknown"
	}
}

// readinessToRecommendations returns recommendations keyed by readiness level.
func readinessToRecommendations(r crypto.PQCReadiness, name string) []model.Recommendation {
	switch r {
	case crypto.ClassicalOnly:
		return []model.Recommendation{
			{
				Title:       "Plan migration to PQC-enabled alternative",
				Description: fmt.Sprintf("%s uses classical-only cryptography. Identify a PQC-ready alternative or enable hybrid mode.", name),
				Action:      "upgrade",
			},
		}
	case crypto.Hybrid:
		return []model.Recommendation{
			{
				Title:       "Verify or enable hybrid PQC mode",
				Description: fmt.Sprintf("%s supports hybrid PQC. Ensure it is configured for hybrid key exchange or signatures.", name),
				Action:      "upgrade",
			},
		}
	case crypto.PQCNative:
		return []model.Recommendation{
			{
				Title:       "Verify PQC algorithm configuration",
				Description: fmt.Sprintf("%s provides native PQC algorithms. Verify the strongest available algorithms are in use.", name),
				Action:      "review",
			},
		}
	default:
		return []model.Recommendation{
			{
				Title:       "Review manually",
				Description: fmt.Sprintf("Check whether %s uses classical or post-quantum cryptography.", name),
				Action:      "review",
			},
		}
	}
}

// isCryptoRelated returns true if name contains any crypto-related substring.
func isCryptoRelated(name string) bool {
	for _, marker := range cryptoDLLSubstrings {
		if strings.Contains(name, marker) {
			return true
		}
	}
	return false
}

func init() {
	scanner.Register(NewDefault())
}
