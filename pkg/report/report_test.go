package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pqc-assessment/pqcscan/pkg/model"
)

func sampleAssessment() model.Assessment {
	return model.Assessment{
		Result: model.AssessmentResult{
			Target:     "example.com:443",
			ModulesRun: []string{"tls", "ssh"},
		},
		OverallRisk: "medium",
		Score:       60,
		Dimensions: map[string]model.DimensionScore{
			"tooling":     {Name: "tooling", Score: 70, MaxScore: 100, Description: "PQC tooling coverage"},
			"governance":  {Name: "governance", Score: 50, MaxScore: 100, Description: "PQC policy maturity"},
			"roadmap":     {Name: "roadmap", Score: 40, MaxScore: 100, Description: "PQC migration progress"},
		},
		Compliance: map[string]model.ComplianceStatus{
			"NIST SP 800-208": {Standard: "NIST SP 800-208", Compliant: false, Gaps: []string{"RSA-2048 still in use", "No ML-KEM deployment"}},
			"FIPS 203":        {Standard: "FIPS 203", Compliant: false, Gaps: []string{"ML-KEM not enabled"}},
		},
		Recommendations: []model.Recommendation{
			{Title: "Enable ML-KEM", Description: "Deploy ML-KEM-768 for key exchange", Action: "upgrade"},
			{Title: "Replace RSA-2048", Description: "Migrate to Ed25519 or ML-DSA", Action: "replace"},
		},
		GeneratedAt: time.Now().UTC(),
	}
}

func TestReportHTMLSmoke(t *testing.T) {
	a := sampleAssessment()
	var buf bytes.Buffer
	if err := GenerateHTML(&buf, a); err != nil {
		t.Fatalf("GenerateHTML: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "<!DOCTYPE html>") {
		t.Error("expected HTML doctype")
	}
	if !strings.Contains(output, "example.com:443") {
		t.Error("expected target in HTML")
	}
	if !strings.Contains(output, "QRAMM Dimension Scores") {
		t.Error("expected dimensions section in HTML")
	}
	if !strings.Contains(output, "Compliance Status") {
		t.Error("expected compliance section in HTML")
	}
}

func TestReportMarkdownSmoke(t *testing.T) {
	a := sampleAssessment()
	var buf bytes.Buffer
	if err := GenerateMarkdown(&buf, a); err != nil {
		t.Fatalf("GenerateMarkdown: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "# PQC Assessment Report") {
		t.Error("expected report title in Markdown")
	}
	if !strings.Contains(output, "example.com:443") {
		t.Error("expected target in Markdown")
	}
	if !strings.Contains(output, "QRAMM Dimension Scores") {
		t.Error("expected dimensions section in Markdown")
	}
	if !strings.Contains(output, "Compliance Status") {
		t.Error("expected compliance section in Markdown")
	}
}

func TestReportContainsFindings(t *testing.T) {
	a := sampleAssessment()
	var buf bytes.Buffer
	if err := GenerateHTML(&buf, a); err != nil {
		t.Fatalf("GenerateHTML: %v", err)
	}

	output := buf.String()
	// Verify recommendations are present.
	if !strings.Contains(output, "Enable ML-KEM") {
		t.Error("expected recommendation in HTML")
	}
	if !strings.Contains(output, "Replace RSA-2048") {
		t.Error("expected recommendation in HTML")
	}
	// Verify compliance gaps are present.
	if !strings.Contains(output, "RSA-2048 still in use") {
		t.Error("expected compliance gap in HTML")
	}
}

func TestReportEmptyAssessment(t *testing.T) {
	// Verify the report doesn't crash on an empty assessment.
	a := model.Assessment{
		Result:     model.AssessmentResult{Target: "test"},
		Dimensions: map[string]model.DimensionScore{},
		Compliance: map[string]model.ComplianceStatus{},
	}
	var buf bytes.Buffer
	if err := GenerateHTML(&buf, a); err != nil {
		t.Fatalf("GenerateHTML with empty assessment: %v", err)
	}
	if err := GenerateMarkdown(&buf, a); err != nil {
		t.Fatalf("GenerateMarkdown with empty assessment: %v", err)
	}
}

func TestReportJSONSmoke(t *testing.T) {
	a := sampleAssessment()
	var buf bytes.Buffer
	if err := GenerateJSON(&buf, a); err != nil {
		t.Fatalf("GenerateJSON: %v", err)
	}

	output := buf.String()

	// Verify it is valid JSON.
	var parsed model.Assessment
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}

	// Verify key fields are present in the output string (pretty-printed).
	if !strings.Contains(output, "example.com:443") {
		t.Error("expected target in JSON output")
	}
	if !strings.Contains(output, `"overall_risk": "medium"`) {
		t.Error("expected overall_risk field in JSON output")
	}
	if !strings.Contains(output, `"score": 60`) {
		t.Error("expected score field in JSON output")
	}

	// Verify the parsed struct matches.
	if parsed.Result.Target != "example.com:443" {
		t.Errorf("parsed target = %q; want %q", parsed.Result.Target, "example.com:443")
	}
	if parsed.Score != 60 {
		t.Errorf("parsed score = %d; want %d", parsed.Score, 60)
	}
	if parsed.OverallRisk != "medium" {
		t.Errorf("parsed overall_risk = %q; want %q", parsed.OverallRisk, "medium")
	}
}

func TestReportJSONEmptyAssessment(t *testing.T) {
	a := model.Assessment{
		Result:     model.AssessmentResult{Target: "test"},
		Dimensions: map[string]model.DimensionScore{},
		Compliance: map[string]model.ComplianceStatus{},
	}
	var buf bytes.Buffer
	if err := GenerateJSON(&buf, a); err != nil {
		t.Fatalf("GenerateJSON with empty assessment: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "test") {
		t.Error("expected target in JSON output for empty assessment")
	}
}
