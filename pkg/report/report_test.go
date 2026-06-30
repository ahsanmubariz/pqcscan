package report

import (
	"bytes"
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
