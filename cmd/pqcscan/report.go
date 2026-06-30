package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/pqc-assessment/pqcscan/pkg/assess"
	"github.com/pqc-assessment/pqcscan/pkg/model"
	"github.com/pqc-assessment/pqcscan/pkg/report"
)

type reportOptions struct {
	input  string // path to ScanResult JSON or Assessment JSON
	output string // path for report output
	format string // "html", "md", or "json"
}

func newReportCommand() *cobra.Command {
	opts := &reportOptions{}

	cmd := &cobra.Command{
		Use:   "report",
		Short: "Generate HTML, Markdown, or JSON report from a scan result",
		Long:  "Read a ScanResult JSON from a previous scan and generate an HTML, Markdown, or JSON report.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runReport(cmd, opts)
		},
	}

	cmd.Flags().StringVar(&opts.input, "input", "", "path to ScanResult JSON (required)")
	cmd.Flags().StringVar(&opts.output, "output", "", "path for report output (default: stdout)")
	cmd.Flags().StringVar(&opts.format, "format", "html", "output format: html, md, or json")

	cmd.MarkFlagRequired("input")

	return cmd
}

func runReport(cmd *cobra.Command, opts *reportOptions) error {
	data, err := os.ReadFile(opts.input)
	if err != nil {
		return fmt.Errorf("read input: %w", err)
	}

	// Try to parse as Assessment first, then as ScanResult.
	var assessment model.Assessment
	if err := json.Unmarshal(data, &assessment); err != nil || assessment.GeneratedAt.IsZero() {
		// Not a valid Assessment; try ScanResult and convert.
		var result model.ScanResult
		if err := json.Unmarshal(data, &result); err != nil {
			return fmt.Errorf("parse input as ScanResult or Assessment: %w", err)
		}
		assessment = assess.Assess(result)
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
	case "html":
		return report.GenerateHTML(out, assessment)
	case "md", "markdown":
		return report.GenerateMarkdown(out, assessment)
	case "json":
		return report.GenerateJSON(out, assessment)
	default:
		return fmt.Errorf("unknown format %q (supported: html, md, json)", opts.format)
	}
}
