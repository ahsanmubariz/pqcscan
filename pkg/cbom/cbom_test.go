package cbom

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/pqc-assessment/pqcscan/pkg/model"
)

func TestCBOMRoundTrip(t *testing.T) {
	assessment := model.Assessment{
		Result: model.AssessmentResult{
			Target:     "example.com:443",
			ModulesRun: []string{"tls", "ssh"},
		},
		OverallRisk: "medium",
		Score:       60,
		Dimensions: map[string]model.DimensionScore{
			"tooling": {Name: "tooling", Score: 70, MaxScore: 100, Description: "PQC tooling coverage"},
		},
		GeneratedAt: time.Now().UTC(),
	}

	var buf bytes.Buffer
	if err := ExportToJSON(assessment, &buf); err != nil {
		t.Fatalf("ExportToJSON: %v", err)
	}

	// Verify the output is valid JSON with CycloneDX fields.
	var parsed map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if _, ok := parsed["bomFormat"]; !ok {
		t.Error("missing bomFormat field in JSON output")
	}
	if _, ok := parsed["specVersion"]; !ok {
		t.Error("missing specVersion field in JSON output")
	}
}

func TestCBOMCryptoExtension(t *testing.T) {
	assessment := model.Assessment{
		Result: model.AssessmentResult{
			Target: "example.com:443",
		},
		Findings: []model.Finding{
			{
				ID:       "tls:host:example.com:443:cipher",
				Module:   "tls",
				Severity: model.SeverityHigh,
				Title:    "TLS 1.2 with weak cipher",
				Asset: model.Asset{
					Type:     "host",
					Location: "example.com:443",
				},
				QuantumRisk: model.QuantumRisk{
					Level:     "high",
					Reason:    "TLS 1.2 lacks mandatory AEAD",
					Algorithm: "TLS 1.2",
				},
			},
			{
				ID:       "deps:go.sum:library:crypto/rsa",
				Module:   "deps",
				Severity: model.SeverityHigh,
				Title:    "ClassicalOnly PQC readiness: crypto/rsa",
				Asset: model.Asset{
					Type:     "dependency",
					Location: "crypto/rsa",
				},
				QuantumRisk: model.QuantumRisk{
					Level:     "high",
					Reason:    "RSA is vulnerable to Shor's algorithm",
					Algorithm: "RSA-2048",
				},
			},
		},
		GeneratedAt: time.Now().UTC(),
	}

	var buf bytes.Buffer
	if err := ExportToJSON(assessment, &buf); err != nil {
		t.Fatalf("ExportToJSON: %v", err)
	}

	output := buf.String()
	// Verify crypto-properties extension is present.
	if !strings.Contains(output, "pqcscan:") {
		t.Error("expected pqcscan crypto-properties extension in output")
	}
	// Verify components are present.
	if !strings.Contains(output, "components") {
		t.Error("expected components array in output")
	}
	// Verify that the findings produced components with crypto properties.
	if !strings.Contains(output, "cryptoProperties") {
		t.Error("expected cryptoProperties in output")
	}
	if !strings.Contains(output, "assetType") {
		t.Error("expected assetType in cryptoProperties")
	}
}

func TestCBOMXML(t *testing.T) {
	assessment := model.Assessment{
		Result: model.AssessmentResult{
			Target: "example.com:443",
		},
		GeneratedAt: time.Now().UTC(),
	}

	var buf bytes.Buffer
	if err := ExportToXML(assessment, &buf); err != nil {
		t.Fatalf("ExportToXML: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "<?xml") {
		t.Error("expected XML declaration in output")
	}
	if !strings.Contains(output, "bom") {
		t.Error("expected bom element in XML output")
	}
}

func TestCBOMCLI(t *testing.T) {
	// Create a temporary ScanResult JSON file.
	result := model.ScanResult{
		Target:     "example.com:443",
		Started:    time.Now().UTC(),
		Finished:   time.Now().UTC(),
		ModulesRun: []string{"tls"},
		Findings: []model.Finding{
			{
				ID:       "tls:host:example.com:443:cipher",
				Module:   "tls",
				Severity: model.SeverityHigh,
				Title:    "TLS 1.2 with weak cipher",
				Asset: model.Asset{
					Type:     "host",
					Location: "example.com:443",
				},
				QuantumRisk: model.QuantumRisk{
					Level:     "high",
					Reason:    "TLS 1.2 lacks mandatory AEAD",
					Algorithm: "TLS 1.2",
				},
			},
		},
	}

	inputFile := t.TempDir() + "/scan.json"
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := writeFile(inputFile, data); err != nil {
		t.Fatalf("write input: %v", err)
	}

	outputFile := t.TempDir() + "/cbom.json"

	// Simulate the cbom command logic.
	cmd := &cobra.Command{
		Use: "cbom",
		RunE: func(cmd *cobra.Command, args []string) error {
			input, _ := cmd.Flags().GetString("input")
			output, _ := cmd.Flags().GetString("output")
			format, _ := cmd.Flags().GetString("format")

			data, err := os.ReadFile(input)
			if err != nil {
				return fmt.Errorf("read input: %w", err)
			}
			var r model.ScanResult
			if err := json.Unmarshal(data, &r); err != nil {
				return fmt.Errorf("parse: %w", err)
			}
			assessment := model.Assessment{
				Result: model.AssessmentResult{
					Target:     r.Target,
					ModulesRun: r.ModulesRun,
				},
				GeneratedAt: r.Finished,
			}
			var out *os.File
			if output != "" {
				out, err = os.Create(output)
				if err != nil {
					return err
				}
				defer out.Close()
			} else {
				out = os.Stdout
			}
			switch format {
			case "json":
				return ExportToJSON(assessment, out)
			case "xml":
				return ExportToXML(assessment, out)
			default:
				return fmt.Errorf("unknown format")
			}
		},
	}
	cmd.Flags().String("input", "", "")
	cmd.Flags().String("output", "", "")
	cmd.Flags().String("format", "json", "")
	cmd.SetArgs([]string{"--input", inputFile, "--output", outputFile, "--format", "json"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("cbom command failed: %v", err)
	}

	// Verify the output file exists and is valid JSON.
	outData, err := os.ReadFile(outputFile)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal(outData, &parsed); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if _, ok := parsed["bomFormat"]; !ok {
		t.Error("expected bomFormat in CLI output")
	}
}

func writeFile(path string, data []byte) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(data)
	return err
}
