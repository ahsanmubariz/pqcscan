package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/model"
	"github.com/pqc-assessment/pqcscan/pkg/scanner"
	"github.com/pqc-assessment/pqcscan/pkg/target"
)

const defaultModuleTimeout = 30 * time.Second

// scanOptions holds the CLI flags for the scan subcommand.
type scanOptions struct {
	modules string // comma-separated list; empty = all enabled
	output  string // path to write JSON output
	format  string // "text" or "json"
	timeout time.Duration
}

// newScanCommand creates the scan subcommand.
func newScanCommand() *cobra.Command {
	opts := &scanOptions{}

	cmd := &cobra.Command{
		Use:   "scan <target>",
		Short: "Run PQC assessment against a target",
		Long: `Run a Post-Quantum Cryptography assessment against the given
target (host:port, directory path, repository URL, or document path).
Modules are dispatched based on target kind and module availability.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd, args[0], opts)
		},
	}

	cmd.Flags().StringVar(&opts.modules, "modules", "", "comma-separated list of modules to run (default: all enabled)")
	cmd.Flags().StringVar(&opts.output, "output", "", "path to write JSON output")
	cmd.Flags().StringVar(&opts.format, "format", "text", "output format: text or json")
	cmd.Flags().DurationVar(&opts.timeout, "timeout", defaultModuleTimeout, "per-module timeout")

	return cmd
}

// resolveTargetKind determines the target.Kind from the raw target string.
func resolveTargetKind(raw string) target.Kind {
	// Host:port pattern (e.g. example.com:443, 192.168.1.1:22)
	if isHostPort(raw) {
		return target.Host
	}

	// URL patterns
	if strings.HasPrefix(raw, "https://") || strings.HasPrefix(raw, "http://") {
		return target.Host
	}
	if strings.HasPrefix(raw, "git@") || strings.HasPrefix(raw, "ssh://") {
		return target.Repo
	}

	// File extensions suggest a document target
	if isDocumentPath(raw) {
		return target.Document
	}

	// If the target is a directory that looks like a git repo
	if isDir(raw) && isGitRepo(raw) {
		return target.Repo
	}

	// Default: filesystem for any existing path
	if pathExists(raw) {
		return target.Filesystem
	}

	// Fallback: assume host (could be a hostname without port)
	return target.Host
}

// isHostPort reports whether s matches a host:port pattern.
func isHostPort(s string) bool {
	// Must contain exactly one colon and the part after must be numeric
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return false
	}
	port := parts[1]
	if port == "" {
		return false
	}
	for _, c := range port {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// isDocumentPath reports whether the file extension suggests a document.
func isDocumentPath(s string) bool {
	lower := strings.ToLower(s)
	for _, ext := range []string{".pdf", ".md", ".txt", ".doc", ".docx"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

// isDir reports whether the path exists and is a directory.
func isDir(s string) bool {
	info, err := os.Stat(s)
	return err == nil && info.IsDir()
}

// isGitRepo reports whether the path contains a .git directory.
func isGitRepo(s string) bool {
	info, err := os.Stat(s + "/.git")
	return err == nil && info.IsDir()
}

// pathExists reports whether the path exists on the filesystem.
func pathExists(s string) bool {
	_, err := os.Stat(s)
	return err == nil
}

// runScan executes the scan: loads config, resolves target, dispatches to
// modules, and aggregates results.
func runScan(cmd *cobra.Command, rawTarget string, opts *scanOptions) error {
	cfg, err := loadScanConfig()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	tgt := target.Target{
		Kind:     resolveTargetKind(rawTarget),
		Location: rawTarget,
		Metadata: map[string]string{},
	}

	modules := resolveModules(opts.modules, cfg, tgt.Kind)

	started := time.Now().UTC()
	var allFindings []model.Finding
	var modulesRun []string

	for _, mod := range modules {
		modName := mod.Name()
		modCfg := cfg.ModuleConfig(modName)
		if !cfg.IsEnabled(modName) {
			continue
		}

		modulesRun = append(modulesRun, modName)

		ctx, cancel := context.WithTimeout(cmd.Context(), opts.timeout)
		findings, err := mod.Scan(ctx, modCfg, tgt)
		cancel()

		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "warning: module %q failed: %v\n", modName, err)
			continue
		}

		allFindings = append(allFindings, findings...)
	}

	finished := time.Now().UTC()

	result := model.ScanResult{
		Target:     rawTarget,
		Started:    started,
		Finished:   finished,
		Findings:   allFindings,
		ModulesRun: modulesRun,
	}

	// Print summary
	printSummary(cmd, result, opts.format)

	// Write JSON output if requested
	if opts.output != "" {
		if err := writeJSON(opts.output, result); err != nil {
			return fmt.Errorf("write output: %w", err)
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "results written to %s\n", opts.output)
	}

	return nil
}

// loadScanConfig loads configuration from .pqcscan.yaml, or returns a default
// config if the file does not exist.
func loadScanConfig() (*config.Config, error) {
	const defaultPath = ".pqcscan.yaml"
	if _, err := os.Stat(defaultPath); err != nil {
		// No config file found; use defaults (all modules enabled).
		return &config.Config{}, nil
	}
	return config.Load(defaultPath)
}

// resolveModules returns the list of modules to run. If moduleNames is empty,
// it returns all registered modules that accept the given target kind.
// Otherwise it filters by the requested module names.
func resolveModules(moduleNames string, cfg *config.Config, kind target.Kind) []scanner.Module {
	all := scanner.List()

	if moduleNames == "" {
		// All enabled modules that support this target kind
		var out []scanner.Module
		for _, mod := range all {
			if !cfg.IsEnabled(mod.Name()) {
				continue
			}
			if acceptsKind(mod, kind) {
				out = append(out, mod)
			}
		}
		return out
	}

	// Filter by requested names
	requested := strings.Split(moduleNames, ",")
	nameSet := make(map[string]struct{}, len(requested))
	for _, n := range requested {
		n = strings.TrimSpace(n)
		if n != "" {
			nameSet[n] = struct{}{}
		}
	}

	var out []scanner.Module
	for _, mod := range all {
		if _, ok := nameSet[mod.Name()]; !ok {
			continue
		}
		if !cfg.IsEnabled(mod.Name()) {
			continue
		}
		if acceptsKind(mod, kind) {
			out = append(out, mod)
		}
	}
	return out
}

// acceptsKind reports whether the module can handle the given target kind.
func acceptsKind(mod scanner.Module, kind target.Kind) bool {
	for _, k := range mod.TargetKinds() {
		if k == kind {
			return true
		}
	}
	return false
}

// printSummary writes a human-readable summary of the scan result to the
// command's stdout. In JSON format mode it writes the full result as JSON.
func printSummary(cmd *cobra.Command, result model.ScanResult, format string) {
	if format == "json" {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		if err := enc.Encode(result); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "error encoding json: %v\n", err)
		}
		return
	}

	// Count by severity
	counts := make(map[model.Severity]int)
	for _, f := range result.Findings {
		counts[f.Severity]++
	}

	fmt.Fprintf(cmd.OutOrStdout(), "Scan target: %s\n", result.Target)
	fmt.Fprintf(cmd.OutOrStdout(), "Modules run: %s\n", strings.Join(result.ModulesRun, ", "))
	fmt.Fprintf(cmd.OutOrStdout(), "Duration: %s\n", result.Finished.Sub(result.Started).Round(time.Millisecond))
	fmt.Fprintf(cmd.OutOrStdout(), "Findings: %d total\n", len(result.Findings))

	for _, sev := range []model.Severity{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityInfo} {
		if c, ok := counts[sev]; ok {
			fmt.Fprintf(cmd.OutOrStdout(), "  %s: %d\n", sev, c)
		}
	}
}

// writeJSON marshals the ScanResult and writes it to path.
func writeJSON(path string, result model.ScanResult) error {
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal json: %w", err)
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("write file: %w", err)
	}
	return nil
}
