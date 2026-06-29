// Package deps implements Module for dependency manifest scanning. It
// parses common dependency manifests (go.sum, package-lock.json,
// requirements.txt, pom.xml, Gemfile.lock, Cargo.lock) and looks up each
// dependency in the crypto library catalog to emit PQC readiness findings.
package deps

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/crypto"
	"github.com/pqc-assessment/pqcscan/pkg/model"
	"github.com/pqc-assessment/pqcscan/pkg/scanner"
	"github.com/pqc-assessment/pqcscan/pkg/target"
)

// Module implements scanner.Module for dependency manifest analysis.
type Module struct {
	name string
}

// NewDefault returns a Module with the canonical name "deps".
func NewDefault() *Module {
	return &Module{name: "deps"}
}

// NewWithName returns a Module with an explicit name. It exists to support
// tests that must register multiple deps modules without colliding.
func NewWithName(name string) *Module {
	return &Module{name: name}
}

func (m *Module) Name() string               { return m.name }
func (m *Module) TargetKinds() []target.Kind { return []target.Kind{target.Repo, target.Filesystem} }

// Scan reads dependency manifests from the target directory, parses them,
// and emits a Finding for every dependency with its PQC readiness level.
// Dependencies not in the catalog receive an "unknown" readiness with a
// recommendation to review manually.
func (m *Module) Scan(ctx context.Context, cfg config.Module, t target.Target) ([]model.Finding, error) {
	if !cfg.Enabled {
		return nil, nil
	}

	manifests := []string{
		"go.sum",
		"package-lock.json",
		"requirements.txt",
		"pom.xml",
		"Gemfile.lock",
		"Cargo.lock",
	}

	var findings []model.Finding
	for _, manifest := range manifests {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}

		path := joinPath(t.Location, manifest)
		data, err := os.ReadFile(path)
		if err != nil {
			// Manifest not present — not an error, just skip.
			continue
		}

		deps, perr := parseManifest(manifest, data)
		if perr != nil {
			// Record parse failure as an informational finding.
			findings = append(findings, model.Finding{
				ID:     fmt.Sprintf("%s:%s:parse_error", m.name, manifest),
				Module: m.name,
				Asset: model.Asset{
					Type:     "dependency-manifest",
					Location: path,
				},
				Severity:    model.SeverityLow,
				Title:       fmt.Sprintf("Failed to parse %s", manifest),
				Description: perr.Error(),
				QuantumRisk: model.QuantumRisk{
					Level:  "unknown",
					Reason: "Manifest could not be parsed; manual review required.",
				},
				DiscoveredAt: time.Now().UTC(),
			})
			continue
		}

		for _, dep := range deps {
			f := m.lookupFinding(manifest, dep)
			findings = append(findings, f)
		}
	}

	return findings, nil
}

// lookupFinding looks up a dependency in the crypto catalog and produces a
// Finding with the appropriate PQC readiness level.
func (m *Module) lookupFinding(manifest string, dep dependency) model.Finding {
	lib, known := crypto.Lookup(dep.Name)
	if !known {
		return model.Finding{
			ID:     fmt.Sprintf("%s:%s:library:%s", m.name, manifest, dep.Name),
			Module: m.name,
			Asset: model.Asset{
				Type:     "dependency",
				Location: dep.Name,
				Metadata: map[string]string{
					"manifest": manifest,
					"version":  dep.Version,
				},
			},
			Severity:    model.SeverityMedium,
			Title:       fmt.Sprintf("Unknown PQC readiness: %s", dep.Name),
			Description: fmt.Sprintf("Dependency %s (version %s) is not in the crypto catalog. Manual review recommended.", dep.Name, dep.Version),
			QuantumRisk: model.QuantumRisk{
				Level:  "unknown",
				Reason: "Library not found in PQC readiness catalog.",
			},
			Recommendations: []model.Recommendation{
				{
					Title:       "Review dependency manually",
					Description: fmt.Sprintf("Check whether %s uses classical or post-quantum cryptographic algorithms.", dep.Name),
					Action:      "review",
				},
			},
			DiscoveredAt: time.Now().UTC(),
		}
	}

	severity := readinessToSeverity(lib.PQCReadiness)
	return model.Finding{
		ID:     fmt.Sprintf("%s:%s:library:%s", m.name, manifest, dep.Name),
		Module: m.name,
		Asset: model.Asset{
			Type:     "dependency",
			Location: dep.Name,
			Metadata: map[string]string{
				"manifest":      manifest,
				"version":       dep.Version,
				"pqc_readiness": string(lib.PQCReadiness),
				"catalog_name":  lib.Name,
			},
		},
		Severity:    severity,
		Title:       fmt.Sprintf("%s PQC readiness: %s", lib.PQCReadiness, dep.Name),
		Description: lib.Notes,
		QuantumRisk: model.QuantumRisk{
			Level:  readinessToRiskLevel(lib.PQCReadiness),
			Reason: lib.Notes,
		},
		Recommendations: readinessToRecommendations(lib.PQCReadiness, dep.Name),
		DiscoveredAt:    time.Now().UTC(),
	}
}

// readinessToSeverity maps PQC readiness to a finding severity.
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

// readinessToRiskLevel maps PQC readiness to a quantum risk level.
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

// readinessToRecommendations returns appropriate recommendations based on
// PQC readiness level.
func readinessToRecommendations(r crypto.PQCReadiness, name string) []model.Recommendation {
	switch r {
	case crypto.ClassicalOnly:
		return []model.Recommendation{
			{
				Title:       "Plan migration to PQC-enabled alternative",
				Description: fmt.Sprintf("%s uses classical-only cryptography. Identify a PQC-ready alternative or enable hybrid mode if available.", name),
				Action:      "upgrade",
			},
		}
	case crypto.Hybrid:
		return []model.Recommendation{
			{
				Title:       "Enable or verify hybrid PQC mode",
				Description: fmt.Sprintf("%s supports hybrid PQC. Ensure the library is configured to use hybrid key exchange or signatures.", name),
				Action:      "upgrade",
			},
		}
	case crypto.PQCNative:
		return []model.Recommendation{
			{
				Title:       "Verify PQC algorithm configuration",
				Description: fmt.Sprintf("%s provides native PQC algorithms. Verify that the strongest available PQC algorithms are in use.", name),
				Action:      "review",
			},
		}
	default:
		return []model.Recommendation{
			{
				Title:       "Review dependency manually",
				Description: fmt.Sprintf("Check whether %s uses classical or post-quantum cryptographic algorithms.", name),
				Action:      "review",
			},
		}
	}
}

// dependency represents a parsed dependency from any manifest.
type dependency struct {
	Name    string
	Version string
}

// parseManifest dispatches to the appropriate parser based on the manifest
// filename. Returns an error if the manifest format is unrecognised or
// cannot be parsed.
func parseManifest(name string, data []byte) ([]dependency, error) {
	switch name {
	case "go.sum":
		return parseGoSum(data)
	case "package-lock.json":
		return parsePackageLockJSON(data)
	case "requirements.txt":
		return parseRequirementsTxt(data)
	case "pom.xml":
		return parsePomXML(data)
	case "Gemfile.lock":
		return parseGemfileLock(data)
	case "Cargo.lock":
		return parseCargoLock(data)
	default:
		return nil, fmt.Errorf("unsupported manifest: %s", name)
	}
}

// parseGoSum parses a go.sum file. Each line has the format:
//
//	module-path version[/go.mod] hash
//
// We extract the module path as the dependency name and the version.
func parseGoSum(data []byte) ([]dependency, error) {
	var deps []dependency
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		modPath := fields[0]
		version := fields[1]
		// Strip /go.mod suffix from version field.
		if idx := strings.Index(version, "/"); idx != -1 {
			version = version[:idx]
		}
		deps = append(deps, dependency{Name: modPath, Version: version})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan go.sum: %w", err)
	}
	return deps, nil
}

// npmPackageLock represents the structure of a package-lock.json file.
type npmPackageLock struct {
	Packages map[string]npmPackage `json:"packages"`
}

// npmPackage represents a single entry in the packages map.
type npmPackage struct {
	Version string `json:"version"`
}

// parsePackageLockJSON parses a package-lock.json file. It extracts the
// "packages" object and reads each key as a dependency name with its
// version.
func parsePackageLockJSON(data []byte) ([]dependency, error) {
	var lock npmPackageLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("parse package-lock.json: %w", err)
	}
	var deps []dependency
	for name, pkg := range lock.Packages {
		// Skip the empty root entry.
		if name == "" {
			continue
		}
		// Strip "node_modules/" prefix for cleaner names.
		cleanName := strings.TrimPrefix(name, "node_modules/")
		deps = append(deps, dependency{Name: cleanName, Version: pkg.Version})
	}
	return deps, nil
}

// parseRequirementsTxt parses a requirements.txt file. Each line has the
// format:
//
//	package-name==version
//	package-name>=version
//	package-name  (no version)
//
// Lines starting with # are comments.
func parseRequirementsTxt(data []byte) ([]dependency, error) {
	var deps []dependency
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip extras like [security] after the package name.
		name, version := splitRequirement(line)
		deps = append(deps, dependency{Name: name, Version: version})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan requirements.txt: %w", err)
	}
	return deps, nil
}

// splitRequirement splits a requirements.txt line into name and version.
// Supports ==, >=, <=, ~=, and != specifiers.
var requirementSep = regexp.MustCompile(`^(>=|<=|~=|!=|===|==|>|<)?\s*`)

func splitRequirement(line string) (name, version string) {
	// Find the first occurrence of a version specifier.
	idx := -1
	for i, c := range line {
		if c == '=' || c == '>' || c == '<' || c == '~' || c == '!' {
			idx = i
			break
		}
	}
	if idx == -1 {
		return line, ""
	}
	name = strings.TrimSpace(line[:idx])
	rest := line[idx:]
	// Strip the specifier from the version.
	rest = requirementSep.ReplaceAllString(rest, "")
	return name, strings.TrimSpace(rest)
}

// parsePomXML performs lightweight parsing of a pom.xml file. It extracts
// <dependency> blocks and reads <artifactId> and <version> from each.
func parsePomXML(data []byte) ([]dependency, error) {
	var deps []dependency
	// Find all <dependency> blocks.
	depBlocks := regexp.MustCompile(`<dependency>([\s\S]*?)</dependency>`).
		FindAllStringSubmatch(string(data), -1)
	for _, block := range depBlocks {
		artifact := regexp.MustCompile(`<artifactId>([^<]+)</artifactId>`).
			FindStringSubmatch(block[1])
		version := regexp.MustCompile(`<version>([^<]+)</version>`).
			FindStringSubmatch(block[1])
		if len(artifact) < 2 {
			continue
		}
		dep := dependency{Name: artifact[1]}
		if len(version) >= 2 {
			dep.Version = version[1]
		}
		deps = append(deps, dep)
	}
	return deps, nil
}

// parseGemfileLock performs lightweight parsing of a Gemfile.lock. It
// extracts gem names from the "GEM" section under "specs:".
func parseGemfileLock(data []byte) ([]dependency, error) {
	var deps []dependency
	// Match gem entries like: gem-name (version)
	re := regexp.MustCompile(`^\s{4}(\S+)\s+\((.+)\)$`)
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		matches := re.FindStringSubmatch(scanner.Text())
		if len(matches) == 3 {
			deps = append(deps, dependency{Name: matches[1], Version: matches[2]})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan Gemfile.lock: %w", err)
	}
	return deps, nil
}

// parseCargoLock performs lightweight parsing of a Cargo.lock file. It
// extracts package names and versions from [[package]] blocks.
func parseCargoLock(data []byte) ([]dependency, error) {
	var deps []dependency
	// Match package name and version entries.
	nameRe := regexp.MustCompile(`^\s*name\s*=\s*"([^"]+)"`)
	versionRe := regexp.MustCompile(`^\s*version\s*=\s*"([^"]+)"`)
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	var current dependency
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "[[package]]" {
			if current.Name != "" {
				deps = append(deps, current)
			}
			current = dependency{}
			continue
		}
		if m := nameRe.FindStringSubmatch(line); len(m) == 2 {
			current.Name = m[1]
		}
		if m := versionRe.FindStringSubmatch(line); len(m) == 2 {
			current.Version = m[1]
		}
	}
	if current.Name != "" {
		deps = append(deps, current)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan Cargo.lock: %w", err)
	}
	return deps, nil
}

// joinPath joins directory and filename without importing path/filepath;
// handles trailing slashes.
func joinPath(dir, name string) string {
	if strings.HasSuffix(dir, "/") {
		return dir + name
	}
	return dir + "/" + name
}

func init() {
	scanner.Register(NewDefault())
}
