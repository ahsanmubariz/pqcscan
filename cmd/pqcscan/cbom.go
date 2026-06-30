package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/pqc-assessment/pqcscan/pkg/cbom"
	"github.com/pqc-assessment/pqcscan/pkg/model"
)

type cbomOptions struct {
	input  string // path to ScanResult JSON
	output string // path for CBOM output
	format string // "json" or "xml"
}

func newCBOMCommand() *cobra.Command {
	opts := &cbomOptions{}

	cmd := &cobra.Command{
		Use:   "cbom",
		Short: "Export CycloneDX CBOM from a scan result",
		Long:  "Read a ScanResult JSON from a previous scan and export it as a CycloneDX Crypto-BOM.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCBOM(cmd, opts)
		},
	}

	cmd.Flags().StringVar(&opts.input, "input", "", "path to ScanResult JSON (required)")
	cmd.Flags().StringVar(&opts.output, "output", "", "path for CBOM output (default: stdout)")
	cmd.Flags().StringVar(&opts.format, "format", "json", "output format: json or xml")

	cmd.MarkFlagRequired("input")

	return cmd
}

func runCBOM(cmd *cobra.Command, opts *cbomOptions) error {
	data, err := os.ReadFile(opts.input)
	if err != nil {
		return fmt.Errorf("read input: %w", err)
	}

	var result model.ScanResult
	if err := json.Unmarshal(data, &result); err != nil {
		return fmt.Errorf("parse scan result: %w", err)
	}

	// Convert ScanResult to a minimal Assessment for CBOM export.
	assessment := model.Assessment{
		Result: model.AssessmentResult{
			Target:     result.Target,
			Started:    result.Started,
			Finished:   result.Finished,
			ModulesRun: result.ModulesRun,
		},
		GeneratedAt: result.Finished,
	}

	var out *os.File
	if opts.output == "" {
		out = os.Stdout
	} else {
		f, err := os.Create(opts.output)
		if err != nil {
			return fmt.Errorf("create output: %w", err)
		}
		defer f.Close()
		out = f
	}

	switch opts.format {
	case "json":
		return cbom.ExportToJSON(assessment, out)
	case "xml":
		return cbom.ExportToXML(assessment, out)
	default:
		return fmt.Errorf("unknown format %q (supported: json, xml)", opts.format)
	}
}
