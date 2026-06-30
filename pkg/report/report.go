// Package report generates HTML, Markdown, and JSON reports from pqcscan Assessments.
package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/pqc-assessment/pqcscan/pkg/model"
)

// GenerateHTML writes an HTML report for the given assessment to w.
func GenerateHTML(w io.Writer, a model.Assessment) error {
	tmpl := template.Must(template.New("report").Funcs(template.FuncMap{
		"riskColor": riskColor,
		"joinStrings": func(ss []string) string {
			return strings.Join(ss, ", ")
		},
	}).Parse(htmlTemplate))

	return tmpl.Execute(w, a)
}

// GenerateMarkdown writes a Markdown report for the given assessment to w.
func GenerateMarkdown(w io.Writer, a model.Assessment) error {
	var b strings.Builder

	b.WriteString(fmt.Sprintf("# PQC Assessment Report\n\n"))
	b.WriteString(fmt.Sprintf("**Target:** %s\n\n", a.Result.Target))
	b.WriteString(fmt.Sprintf("**Generated:** %s\n\n", a.GeneratedAt.Format(time.RFC3339)))
	b.WriteString(fmt.Sprintf("**Overall Risk:** %s\n\n", strings.ToUpper(a.OverallRisk)))
	b.WriteString(fmt.Sprintf("**Quantum Readiness Score:** %d/100\n\n", a.Score))

	// Dimensions
	b.WriteString("## QRAMM Dimension Scores\n\n")
	b.WriteString("| Dimension | Score | Max | Description |\n")
	b.WriteString("|-----------|-------|-----|-------------|\n")
	for _, dim := range a.Dimensions {
		b.WriteString(fmt.Sprintf("| %s | %d | %d | %s |\n", dim.Name, dim.Score, dim.MaxScore, dim.Description))
	}
	b.WriteString("\n")

	// Compliance
	b.WriteString("## Compliance Status\n\n")
	b.WriteString("| Standard | Compliant | Gaps |\n")
	b.WriteString("|----------|-----------|------|\n")
	for _, cs := range a.Compliance {
		gaps := "-"
		if len(cs.Gaps) > 0 {
			gaps = strings.Join(cs.Gaps, "; ")
		}
		compliant := "Yes"
		if !cs.Compliant {
			compliant = "No"
		}
		b.WriteString(fmt.Sprintf("| %s | %s | %s |\n", cs.Standard, compliant, gaps))
	}
	b.WriteString("\n")

	// Recommendations
	if len(a.Recommendations) > 0 {
		b.WriteString("## Recommendations\n\n")
		for i, rec := range a.Recommendations {
			b.WriteString(fmt.Sprintf("%d. **%s** — %s\n", i+1, rec.Title, rec.Description))
		}
		b.WriteString("\n")
	}

	_, err := w.Write([]byte(b.String()))
	return err
}

// GenerateJSON writes a pretty-printed JSON representation of the given
// assessment to w, using the same pattern as pkg/cbom.ExportToJSON.
func GenerateJSON(w io.Writer, a model.Assessment) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(a); err != nil {
		return fmt.Errorf("encode json: %w", err)
	}
	return nil
}

func riskColor(level string) string {
	switch level {
	case "critical":
		return "#dc3545"
	case "high":
		return "#fd7e14"
	case "medium":
		return "#ffc107"
	case "low":
		return "#28a745"
	default:
		return "#6c757d"
	}
}

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>PQC Assessment Report - {{.Result.Target}}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 2rem; color: #333; }
  h1 { color: #212529; border-bottom: 2px solid #dee2e6; padding-bottom: 0.5rem; }
  h2 { color: #495057; margin-top: 2rem; }
  table { border-collapse: collapse; width: 100%; margin: 1rem 0; }
  th, td { border: 1px solid #dee2e6; padding: 0.5rem 0.75rem; text-align: left; }
  th { background: #f8f9fa; font-weight: 600; }
  .risk-badge { display: inline-block; padding: 0.25rem 0.5rem; border-radius: 0.25rem; color: white; font-weight: 600; font-size: 0.875rem; }
  .score { font-size: 2rem; font-weight: 700; }
  .meta { color: #6c757d; font-size: 0.875rem; }
</style>
</head>
<body>
<h1>PQC Assessment Report</h1>
<p class="meta">Generated at: {{.GeneratedAt.Format "2006-01-02T15:04:05Z07:00"}}</p>

<h2>Summary</h2>
<p><strong>Target:</strong> {{.Result.Target}}</p>
<p><strong>Modules run:</strong> {{joinStrings .Result.ModulesRun}}</p>
<p><strong>Overall Risk:</strong> <span class="risk-badge" style="background: {{riskColor .OverallRisk}}">{{.OverallRisk}}</span></p>
<p><strong>Quantum Readiness Score:</strong> <span class="score">{{.Score}}/100</span></p>

{{if .Dimensions}}
<h2>QRAMM Dimension Scores</h2>
<table>
  <tr><th>Dimension</th><th>Score</th><th>Max</th><th>Description</th></tr>
  {{range .Dimensions}}
  <tr>
    <td>{{.Name}}</td>
    <td>{{.Score}}</td>
    <td>{{.MaxScore}}</td>
    <td>{{.Description}}</td>
  </tr>
  {{end}}
</table>
{{end}}

{{if .Compliance}}
<h2>Compliance Status</h2>
<table>
  <tr><th>Standard</th><th>Compliant</th><th>Gaps</th></tr>
  {{range .Compliance}}
  <tr>
    <td>{{.Standard}}</td>
    <td>{{if .Compliant}}Yes{{else}}No{{end}}</td>
    <td>{{joinStrings .Gaps}}</td>
  </tr>
  {{end}}
</table>
{{end}}

{{if .Recommendations}}
<h2>Recommendations</h2>
<ol>
  {{range .Recommendations}}
  <li><strong>{{.Title}}</strong> — {{.Description}}</li>
  {{end}}
</ol>
{{end}}

</body>
</html>`
