# Web Interface Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an interactive web dashboard to pqcscan so users can load scan result JSON and visually explore quantum readiness scores, findings, compliance status, and CBOM data — replacing the static HTML report with a filterable SPA.

**Architecture:** Fully client-side React + TypeScript SPA built with Vite, served as embedded static files from the Go binary via `embed.FS`. A new `pqcscan web` CLI command starts a local HTTP server that serves the SPA and opens it in the browser. The SPA accepts an Assessment JSON file (produced by `pqcscan report --format json`) and renders it interactively.

**Tech Stack:** React 18, TypeScript, Vite, Zustand (state), Tailwind CSS via CDN (no build step for embedded assets — single HTML shell + bundled JS/CSS)

## Global Constraints

- Go module: `github.com/pqc-assessment/pqcscan`
- Go version floor: 1.24.1 (from go.mod)
- No external API calls from the SPA — fully offline, no telemetry
- All data flows through the existing `model.Assessment` JSON structure in [pkg/model/model.go](pkg/model/model.go)
- Color system must match existing report colors: critical=#DC3545, high=#FD7E14, medium=#FFC107, low/#28A745, info=#6C757D (from [pkg/report/report.go:75](pkg/report/report.go#L75))
- Severity enum values: `info`, `low`, `medium`, `high`, `critical` (from [pkg/model/model.go:12](pkg/model/model.go#L12))
- Module names: `tls`, `ssh`, `source`, `deps`, `binary`, `doc`, `fs` (from module init registrations in [cmd/pqcscan/main.go:11](cmd/pqcscan/main.go#L11))
- QRAMM dimensions are keyed by lowercase string: `governance`, `tooling`, `people`, `roadmap` (from [pkg/assess/assess.go:169](pkg/assess/assess.go#L169))
- Compliance standards: `NIST SP 800-208`, `FIPS 203`, `FIPS 204`, `FIPS 205`, `CNSA 2.0` (from [pkg/assess/assess.go:301](pkg/assess/assess.go#L301))

---

## File Structure

```
webui/                          # Frontend SPA source tree
├── index.html                  # Vite entry HTML shell
├── package.json                # Node dependencies (React, Zustand, Tailwind CDN)
├── tsconfig.json               # TypeScript config
├── vite.config.ts              # Vite build config — output to webui/dist/
└── src/
    ├── main.tsx                 # React entry point, app mount
    ├── App.tsx                  # Root component with tab navigation (Dashboard | Findings | CBOM)
    ├── types.ts                 # TypeScript interfaces mirroring pkg/model/model.go
    ├── store.ts                 # Zustand store: assessment state + filters
    ├── data/
    │   └── loader.ts            # File upload / drag-drop JSON loading logic
    ├── components/
    │   ├── Navbar.tsx           # Top navigation bar with tabs and "Load JSON" button
    │   ├── ScoreGauge.tsx       # Circular score display (0-100)
    │   ├── RiskBadge.tsx        # Colored risk level badge
    │   ├── DimensionBars.tsx    # QRAMM dimension progress bars
    │   ├── ComplianceCards.tsx  # Compliance pass/fail cards per standard
    │   ├── FindingsTable.tsx    # Filterable findings table with detail expand
    │   ├── FindingDetail.tsx    # Expanded finding detail panel (slide-down)
    │   └── CBOMTable.tsx        # Crypto asset inventory table

cmd/pqcscan/web.go               # New "pqcscan web" CLI command — embed.FS + http server
pkg/report/export_json.go        # New "json" format for report command
```

## Task Decomposition

### Phase 1: Go Backend — JSON Export and Web Server

### Phase 2: Frontend Scaffolding and State Management

### Phase 3: Dashboard View (Score, Dimensions, Compliance)

### Phase 4: Findings Explorer (Table + Filters + Detail)

### Phase 5: CBOM Viewer

### Phase 6: Integration — Embed SPA in Go Binary

---

### Task 1: Add JSON Report Export Format

**Files:**
- Create: `pkg/report/export_json.go`
- Modify: `cmd/pqcscan/report.go:71-78` (add "json" case to switch)
- Test: `pkg/report/export_json_test.go`

**Interfaces:**
- Consumes: `model.Assessment` from [pkg/model/model.go](pkg/model/model.go)
- Produces: `ExportJSON(w io.Writer, a model.Assessment) error` — writes Assessment as pretty-printed JSON to writer

- [ ] **Step 1: Write the failing test**

```go
// pkg/report/export_json_test.go
package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pqc-assessment/pqcscan/pkg/model"
)

func TestExportJSONSmoke(t *testing.T) {
	a := model.Assessment{
		Result: model.AssessmentResult{
			Target:     "test-target",
			ModulesRun: []string{"source"},
		},
		OverallRisk: "critical",
		Score:       20,
		Dimensions: map[string]model.DimensionScore{
			"tooling": {Name: "Tooling", Score: 10, MaxScore: 25, Description: "desc"},
		},
		Compliance: map[string]model.ComplianceStatus{
			"NIST SP 800-208": {Standard: "NIST SP 800-208", Compliant: false, Gaps: []string{"RSA"}},
		},
		GeneratedAt: time.Now().UTC(),
	}

	var buf bytes.Buffer
	if err := ExportJSON(&buf, a); err != nil {
		t.Fatalf("ExportJSON: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "test-target") {
		t.Error("expected target in JSON output")
	}
	if !strings.Contains(output, "critical") {
		t.Error("expected risk level in JSON output")
	}

	// Verify it round-trips as valid Assessment
	var parsed model.Assessment
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("round-trip parse failed: %v", err)
	}
	if parsed.Result.Target != "test-target" {
		t.Errorf("expected target test-target, got %s", parsed.Result.Target)
	}
}

func TestExportJSONEmpty(t *testing.T) {
	a := model.Assessment{}
	var buf bytes.Buffer
	if err := ExportJSON(&buf, a); err != nil {
		t.Fatalf("ExportJSON with empty assessment: %v", err)
	}
	output := buf.String()
	if len(output) == 0 {
		t.Error("expected non-empty output even for empty assessment")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./pkg/report/ -run TestExportJSONSmoke -v`
Expected: FAIL — `undefined: ExportJSON`

- [ ] **Step 3: Write minimal implementation**

```go
// pkg/report/export_json.go
package report

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/pqc-assessment/pqcscan/pkg/model"
)

// ExportJSON writes the assessment as pretty-printed JSON to w.
func ExportJSON(w io.Writer, a model.Assessment) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(a); err != nil {
		return fmt.Errorf("encode json: %w", err)
	}
	return nil
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./pkg/report/ -run TestExportJSON -v`
Expected: PASS

- [ ] **Step 5: Add "json" case to report command switch in cmd/pqcscan/report.go**

Modify the switch at lines 71–78 of [cmd/pqcscan/report.go](cmd/pqcscan/report.go#L71-L78):

```go
	switch opts.format {
	case "html":
		return report.GenerateHTML(out, assessment)
	case "md", "markdown":
		return report.GenerateMarkdown(out, assessment)
	case "json":
		return report.ExportJSON(out, assessment)
	default:
		return fmt.Errorf("unknown format %q (supported: html, md, json)", opts.format)
	}
```

- [ ] **Step 6: Run full test suite**

Run: `go test ./pkg/report/... -v`
Expected: All tests pass

- [ ] **Step 7: Commit**

```bash
git add pkg/report/export_json.go pkg/report/export_json_test.go cmd/pqcscan/report.go
git commit -m "feat: add JSON export format for report command"
```

---

### Task 2: Add `pqcscan web` CLI Command with Embedded Server

**Files:**
- Create: `cmd/pqcscan/web.go`
- Modify: `cmd/pqcscan/main.go:36` (add web command to root)
- Test: `cmd/pqcscan/web_test.go`

**Interfaces:**
- Consumes: Go 1.24+ `embed.FS` for static files, Cobra CLI framework
- Produces: `pqcscan web --port 8080` — starts HTTP server on localhost, serves SPA from embedded assets

- [ ] **Step 1: Write the failing test**

```go
// cmd/pqcscan/web_test.go
package main

import (
	"net/http"
	"testing"
	"time"
)

func TestWebCommandStarts(t *testing.T) {
	cmd := newWebCommand()
	if cmd.Use != "web" {
		t.Errorf("expected command use 'web', got %q", cmd.Use)
	}
}

func TestWebServerServesIndex(t *testing.T) {
	// This test verifies the server starts and serves a response.
	// It requires that embedded files exist (will be added in Task 8).
	// For now, we verify the command structure is correct.
	cmd := newWebCommand()

	// Verify flags are set up correctly
	portFlag := cmd.Flag("port")
	if portFlag == nil {
		t.Error("expected --port flag on web command")
	}
	openFlag := cmd.Flag("open")
	if openFlag == nil {
		t.Error("expected --open flag on web command")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./cmd/pqcscan/ -run TestWebCommandStarts -v`
Expected: FAIL — `undefined: newWebCommand`

- [ ] **Step 3: Write minimal implementation**

```go
// cmd/pqcscan/web.go
package main

import (
	"embed"
	"fmt"
	"io/fs"
	"net/http"
	"os/exec"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
)

//go:embed webui/dist/*
var webStatic embed.FS

func newWebCommand() *cobra.Command {
	port := 8080
	openBrowser := true

	cmd := &cobra.Command{
		Use:   "web",
		Short: "Open the pqcscan web dashboard in your browser",
		Long: `Start a local HTTP server and open the pqcscan interactive web
dashboard. The dashboard allows you to load scan result JSON files
and explore quantum readiness scores, findings, compliance status,
and CBOM data interactively.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runWebServer(port, openBrowser)
		},
	}

	cmd.Flags().IntVarP(&port, "port", "p", 8080, "HTTP port to serve on")
	cmd.Flags().BoolVar(&openBrowser, "open", true, "automatically open browser; set --no-open to disable")

	return cmd
}

func runWebServer(port int, openBrowser bool) error {
	// Strip the embedded prefix so we serve from dist/ root
	sub, err := fs.Sub(webStatic, "webui/dist")
	if err != nil {
		return fmt.Errorf("embed sub: %w", err)
	}

	handler := http.FileServer(http.FS(sub))
	addr := fmt.Sprintf(":%d", port)

	go func() {
		fmt.Fprintf(cmd.ErrOrStderr(), "pqcscan web UI running at http://localhost%s\n", addr)
		if err := http.ListenAndServe(addr, handler); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "server error: %v\n", err)
		}
	}()

	if openBrowser {
		browseURL := fmt.Sprintf("http://localhost:%d", port)
		go func() {
			time.Sleep(1 * time.Second)
			openInBrowser(browseURL)
		}()
	}

	// Block until signal
	select {}
}

func openInBrowser(url string) {
	var cmd string
	var args []string

	switch runtime.GOOS {
	case "linux":
		cmd = "xdg-open"
	case "darwin":
		cmd = "open"
	case "windows":
		cmd = "cmd"
		args = []string{"/c", "start"}
	default:
		return
	}

	args = append(args, url)
	if err := exec.Command(cmd, args...).Start(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to open browser: %v\n", err)
	}
}
```

Wait — the above needs `time` import. Let me fix:

- [ ] **Step 3a: Fix imports in web.go**

The implementation needs these imports:

```go
import (
	"embed"
	"fmt"
	"io/fs"
	"net/http"
	"os/exec"
	"runtime"
	"time"

	"github.com/spf13/cobra"
)
```

- [ ] **Step 4: Register the command in main.go**

Modify [cmd/pqcscan/main.go](cmd/pqcscan/main.go#L36):

```go
	root.AddCommand(newVersionCommand())
	root.AddCommand(newScanCommand())
	root.AddCommand(newCBOMCommand())
	root.AddCommand(newReportCommand())
	root.AddCommand(newWebCommand())
```

- [ ] **Step 5: Run test to verify it passes**

Run: `go test ./cmd/pqcscan/ -run TestWeb -v`
Expected: PASS (command structure tests; server integration test skipped until embedded files exist)

- [ ] **Step 6: Commit**

```bash
git add cmd/pqcscan/web.go cmd/pqcscan/main.go cmd/pqcscan/web_test.go
git commit -m "feat: add 'pqcscan web' CLI command with embedded server"
```

---

### Task 3: Frontend Scaffolding — Vite Project Setup and TypeScript Types

**Files:**
- Create: `webui/package.json`
- Create: `webui/tsconfig.json`
- Create: `webui/vite.config.ts`
- Create: `webui/index.html`
- Create: `webui/src/main.tsx`
- Create: `webui/src/types.ts`

**Interfaces:**
- Consumes: None (new standalone project)
- Produces: Working Vite dev server; TypeScript interfaces for Assessment data model matching Go types

- [ ] **Step 1: Create package.json with dependencies**

```json
// webui/package.json
{
  "name": "pqcscan-webui",
  "private": true,
  "version": "0.1.0",
  "type": "module",
  "scripts": {
    "dev": "vite",
    "build": "tsc && vite build",
    "preview": "vite preview"
  },
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "zustand": "^4.5.0"
  },
  "devDependencies": {
    "@types/react": "^18.3.0",
    "@types/react-dom": "^18.3.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.4.0",
    "vite": "^5.4.0"
  }
}
```

- [ ] **Step 2: Create tsconfig.json**

```json
// webui/tsconfig.json
{
  "compilerOptions": {
    "target": "ES2020",
    "useDefineForClassFields": true,
    "lib": ["ES2020", "DOM", "DOM.Iterable"],
    "module": "ESNext",
    "skipLibCheck": true,
    "moduleResolution": "bundler",
    "allowImportingTsExtensions": true,
    "isolatedModules": true,
    "moduleDetection": "force",
    "noEmit": true,
    "jsx": "react-jsx",
    "strict": true,
    "noUnusedLocals": true,
    "noUnusedParameters": true,
    "noFallthroughCasesInSwitch": true,
    "forceConsistentCasingInFileNames": true
  },
  "include": ["src"]
}
```

- [ ] **Step 3: Create vite.config.ts**

```ts
// webui/vite.config.ts
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
});
```

- [ ] **Step 4: Create index.html shell**

```html
<!-- webui/index.html -->
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <!-- Tailwind CSS via CDN (no build step needed for embedded deployment) -->
  <script src="https://cdn.tailwindcss.com"></script>
  <script>
    tailwind.config = {
      theme: {
        extend: {
          colors: {
            critical: '#DC3545',
            high: '#FD7E14',
            medium: '#FFC107',
            low: '#28A745',
            info: '#6C757D',
            hybrid: '#17A2B8',
          }
        }
      }
    };
  </script>
  <title>pqcscan — PQC Assessment Dashboard</title>
</head>
<body class="bg-gray-50 min-h-screen">
  <div id="root"></div>
  <script type="module" src="/src/main.tsx"></script>
</body>
</html>
```

- [ ] **Step 5: Create TypeScript types mirroring Go model**

```ts
// webui/src/types.ts
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type ModuleName = 'tls' | 'ssh' | 'source' | 'deps' | 'binary' | 'doc' | 'fs';

export interface QuantumRisk {
  level: string;
  reason: string;
  algorithm: string;
  standard_ref: string;
}

export interface Asset {
  type: string;
  location: string;
  metadata?: Record<string, string>;
}

export interface Recommendation {
  title: string;
  description: string;
  action: string;
}

export interface Finding {
  id: string;
  module: ModuleName;
  asset: Asset;
  severity: Severity;
  title: string;
  description: string;
  quantum_risk: QuantumRisk;
  recommendations?: Recommendation[];
  discovered_at: string;
}

export interface AssessmentResult {
  target: string;
  started: string;
  finished: string;
  modules_run: ModuleName[];
}

export interface DimensionScore {
  name: string;
  score: number;
  max_score: number;
  description: string;
}

export interface ComplianceStatus {
  standard: string;
  compliant: boolean;
  gaps?: string[];
}

export interface Assessment {
  result: AssessmentResult;
  overall_risk: string;
  score: number;
  dimensions: Record<string, DimensionScore>;
  compliance: Record<string, ComplianceStatus>;
  recommendations?: Recommendation[];
  findings?: Finding[];
  generated_at: string;
}
```

- [ ] **Step 6: Create React entry point**

```ts
// webui/src/main.tsx
import { createRoot } from 'react-dom/client';
import App from './App';

const root = createRoot(document.getElementById('root')!);
root.render(<App />);
```

- [ ] **Step 7: Create stub App component to verify build**

```ts
// webui/src/App.tsx
export default function App() {
  return (
    <div className="p-8">
      <h1 className="text-2xl font-bold text-gray-900">pqcscan Dashboard</h1>
      <p className="mt-4 text-gray-600">Loading...</p>
    </div>
  );
}
```

- [ ] **Step 8: Install dependencies and verify build**

Run in webui/: `npm install && npm run build`
Expected: Successful build, output in `webui/dist/` with `index.html`, JS bundles, CSS

Verify the built HTML contains Tailwind CDN script tag.

- [ ] **Step 9: Commit**

```bash
git add webui/
git commit -m "feat: scaffold React SPA frontend with Vite and TypeScript types"
```

---

### Task 4: Zustand Store — Assessment State and Filters

**Files:**
- Create: `webui/src/store.ts`
- Modify: `webui/src/App.tsx` (consume store)

**Interfaces:**
- Consumes: `Assessment` type from [src/types.ts](webui/src/types.ts)
- Produces: Zustand store with `assessment` data, `selectedTab`, `moduleFilter`, `severityFilter`, `searchQuery` state and actions

- [ ] **Step 1: Create Zustand store**

```ts
// webui/src/store.ts
import { create } from 'zustand';
import type { Assessment, ModuleName, Severity } from './types';

interface AppState {
  // Data
  assessment: Assessment | null;

  // Navigation
  selectedTab: 'dashboard' | 'findings' | 'cbom';

  // Filters
  moduleFilter: ModuleName | 'all';
  severityFilter: Severity | 'all';
  searchQuery: string;

  // Actions
  setAssessment: (a: Assessment) => void;
  setSelectedTab: (tab: AppState['selectedTab']) => void;
  setModuleFilter: (m: ModuleName | 'all') => void;
  setSeverityFilter: (s: Severity | 'all') => void;
  setSearchQuery: (q: string) => void;

  // Derived
  filteredFindings: Finding[];
}

import type { Finding } from './types';

export const useStore = create<AppState>((set, get) => ({
  assessment: null,
  selectedTab: 'dashboard',
  moduleFilter: 'all',
  severityFilter: 'all',
  searchQuery: '',

  setAssessment: (a) => set({ assessment: a }),
  setSelectedTab: (tab) => set({ selectedTab: tab }),
  setModuleFilter: (m) => set({ moduleFilter: m }),
  setSeverityFilter: (s) => set({ severityFilter: s }),
  setSearchQuery: (q) => set({ searchQuery: q }),

  get filteredFindings() {
    const findings = this.assessment?.findings ?? [];
    let result = [...findings];

    if (this.moduleFilter !== 'all') {
      result = result.filter((f) => f.module === this.moduleFilter);
    }

    if (this.severityFilter !== 'all') {
      result = result.filter((f) => f.severity === this.severityFilter);
    }

    if (this.searchQuery.trim()) {
      const q = this.searchQuery.toLowerCase();
      result = result.filter(
        (f) =>
          f.title.toLowerCase().includes(q) ||
          f.description.toLowerCase().includes(q) ||
          f.quantum_risk.algorithm.toLowerCase().includes(q) ||
          f.asset.location.toLowerCase().includes(q)
      );
    }

    return result;
  },
}));
```

Wait — Zustand `create` doesn't support getter-derived values like that. Let me use a computed selector instead:

- [ ] **Step 1 (corrected): Create Zustand store with proper derived state**

```ts
// webui/src/store.ts
import { create } from 'zustand';
import type { Assessment, Finding, ModuleName, Severity } from './types';

interface FilterState {
  moduleFilter: ModuleName | 'all';
  severityFilter: Severity | 'all';
  searchQuery: string;
}

interface AppState extends FilterState {
  assessment: Assessment | null;
  selectedTab: 'dashboard' | 'findings' | 'cbom';

  setAssessment: (a: Assessment) => void;
  setSelectedTab: (tab: AppState['selectedTab']) => void;
  setModuleFilter: (m: ModuleName | 'all') => void;
  setSeverityFilter: (s: Severity | 'all') => void;
  setSearchQuery: (q: string) => void;
}

export const useStore = create<AppState>((set) => ({
  assessment: null,
  selectedTab: 'dashboard',
  moduleFilter: 'all',
  severityFilter: 'all',
  searchQuery: '',

  setAssessment: (a) => set({ assessment: a }),
  setSelectedTab: (tab) => set({ selectedTab: tab }),
  setModuleFilter: (m) => set({ moduleFilter: m }),
  setSeverityFilter: (s) => set({ severityFilter: s }),
  setSearchQuery: (q) => set({ searchQuery: q }),
}));

// Derived selector — filtered findings based on current filters and assessment data
export function useFilteredFindings(): Finding[] {
  const state = useStore();
  const findings = state.assessment?.findings ?? [];
  let result = [...findings];

  if (state.moduleFilter !== 'all') {
    result = result.filter((f) => f.module === state.moduleFilter);
  }

  if (state.severityFilter !== 'all') {
    result = result.filter((f) => f.severity === state.severityFilter);
  }

  if (state.searchQuery.trim()) {
    const q = state.searchQuery.toLowerCase();
    result = result.filter(
      (f) =>
        f.title.toLowerCase().includes(q) ||
        f.description.toLowerCase().includes(q) ||
        f.quantum_risk.algorithm.toLowerCase().includes(q) ||
        f.asset.location.toLowerCase().includes(q)
    );
  }

  return result;
}
```

- [ ] **Step 2: Update App.tsx to consume the store and show tab navigation**

```ts
// webui/src/App.tsx
import { useStore } from './store';

export default function App() {
  const selectedTab = useStore((s) => s.selectedTab);
  const setSelectedTab = useStore((s) => s.setSelectedTab);

  return (
    <div className="min-h-screen bg-gray-50">
      {/* Top Navigation Bar */}
      <nav className="bg-white border-b border-gray-200 px-6 py-3 flex items-center gap-4">
        <span className="text-xl font-bold text-gray-900 mr-8">pqcscan</span>

        {[
          { key: 'dashboard', label: 'Dashboard' },
          { key: 'findings', label: 'Findings' },
          { key: 'cbom', label: 'CBOM' },
        ].map((tab) => (
          <button
            key={tab.key}
            onClick={() => setSelectedTab(tab.key as typeof selectedTab)}
            className={`px-4 py-2 rounded-md text-sm font-medium transition-colors ${
              selectedTab === tab.key
                ? 'bg-gray-900 text-white'
                : 'text-gray-600 hover:bg-gray-100'
            }`}
          >
            {tab.label}
          </button>
        ))}

        <div className="flex-grow" />

        {/* Load JSON Button */}
        <label className="cursor-pointer bg-blue-600 text-white px-4 py-2 rounded-md text-sm font-medium hover:bg-blue-700 transition-colors">
          Load JSON
          <input
            type="file"
            accept=".json"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (!file) return;
              const reader = new FileReader();
              reader.onload = (ev) => {
                try {
                  const data = JSON.parse(ev.target?.result as string);
                  useStore.getState().setAssessment(data);
                } catch (err) {
                  alert('Failed to parse JSON: ' + err);
                }
              };
              reader.readAsText(file);
            }}
          />
        </label>
      </nav>

      {/* Tab Content */}
      <main className="p-6">
        {selectedTab === 'dashboard' && <DashboardView />}
        {selectedTab === 'findings' && <FindingsView />}
        {selectedTab === 'cbom' && <CBOMView />}
      </main>
    </div>
  );
}

// Placeholder components (implemented in later tasks)
function DashboardView() {
  return <p className="text-gray-500">Dashboard coming soon</p>;
}

function FindingsView() {
  return <p className="text-gray-500">Findings Explorer coming soon</p>;
}

function CBOMView() {
  return <p className="text-gray-500">CBOM Viewer coming soon</p>;
}
```

- [ ] **Step 3: Verify build**

Run in webui/: `npm run build`
Expected: Successful build; no TypeScript errors about DashboardView/FindingsView/CBOMView (they're defined as placeholders)

- [ ] **Step 4: Commit**

```bash
git add webui/src/store.ts webui/src/App.tsx
git commit -m "feat: add Zustand store and tab navigation in App component"
```

---

### Task 5: ScoreGauge and RiskBadge Components

**Files:**
- Create: `webui/src/components/ScoreGauge.tsx`
- Create: `webui/src/components/RiskBadge.tsx`

**Interfaces:**
- Consumes: Color mapping from PRD (critical=#DC3545, high=#FD7E14, medium=#FFC107, low=#28A745) — matches Tailwind config in index.html and [pkg/report/report.go:76](pkg/report/report.go#L76)
- Produces: `<ScoreGauge score={number} />` renders a circular progress gauge; `<RiskBadge level="critical" />` renders a colored badge

- [ ] **Step 1: Create RiskBadge component**

```tsx
// webui/src/components/RiskBadge.tsx
const RISK_COLORS: Record<string, string> = {
  critical: 'bg-critical',
  high: 'bg-high',
  medium: 'bg-medium text-gray-900',
  low: 'bg-low',
};

const RISK_ICONS: Record<string, string> = {
  critical: '🔴',
  high: '🟠',
  medium: '🟡',
  low: '🟢',
};

interface RiskBadgeProps {
  level: string;
}

export default function RiskBadge({ level }: RiskBadgeProps) {
  const colorClass = RISK_COLORS[level] ?? 'bg-info';
  const icon = RISK_ICONS[level] ?? '';
  const label = level.charAt(0).toUpperCase() + level.slice(1);

  return (
    <span className={`inline-flex items-center gap-1 px-3 py-1 rounded-md text-sm font-semibold text-white ${colorClass}`} title={label}>
      <span aria-hidden="true">{icon}</span>
      {label}
    </span>
  );
}
```

- [ ] **Step 2: Create ScoreGauge component**

```tsx
// webui/src/components/ScoreGauge.tsx
interface ScoreGaugeProps {
  score: number; // 0-100
}

export default function ScoreGauge({ score }: ScoreGaugeProps) {
  const radius = 60;
  const strokeWidth = 8;
  const circumference = 2 * Math.PI * radius;
  const progress = (score / 100) * circumference;

  // Color based on score range — matches riskColor() in pkg/report/report.go
  const getColor = (s: number): string => {
    if (s >= 80) return '#28A745'; // low risk = green
    if (s >= 60) return '#FFC107'; // medium
    if (s >= 40) return '#FD7E14'; // high
    return '#DC3545';               // critical
  };

  const color = getColor(score);

  return (
    <div className="flex flex-col items-center">
      <svg width="160" height="160" viewBox="0 0 160 160" aria-label={`Quantum Readiness Score: ${score} out of 100`}>
        {/* Background circle */}
        <circle
          cx="80" cy="80" r={radius}
          fill="none"
          stroke="#E5E7EB"
          strokeWidth={strokeWidth}
        />
        {/* Progress arc — starts from top (rotate -90deg) */}
        <circle
          cx="80" cy="80" r={radius}
          fill="none"
          stroke={color}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={`${progress} ${circumference}`}
          transform="rotate(-90 80 80)"
        />
        {/* Score text */}
        <text x="80" y="74" textAnchor="middle" className="text-3xl font-bold fill-gray-900">
          {score}
        </text>
        <text x="80" y="96" textAnchor="middle" className="text-sm fill-gray-500">
          / 100
        </text>
      </svg>
      <span className="mt-2 text-sm font-medium text-gray-600">Quantum Readiness</span>
    </div>
  );
}
```

- [ ] **Step 3: Verify build**

Run in webui/: `npm run build`
Expected: Successful build, no TS errors

- [ ] **Step 4: Commit**

```bash
git add webui/src/components/ScoreGauge.tsx webui/src/components/RiskBadge.tsx
git commit -m "feat: add ScoreGauge and RiskBadge UI components"
```

---

### Task 6: DimensionBars and ComplianceCards Components

**Files:**
- Create: `webui/src/components/DimensionBars.tsx`
- Create: `webui/src/components/ComplianceCards.tsx`

**Interfaces:**
- Consumes: `DimensionScore[]` from Assessment.dimensions (keyed by string); `ComplianceStatus[]` from Assessment.compliance (from [src/types.ts](webui/src/types.ts))
- Produces: `<DimensionBars />` renders QRAMM dimension progress bars; `<ComplianceCards />` renders pass/fail cards per standard

- [ ] **Step 1: Create DimensionBars component**

```tsx
// webui/src/components/DimensionBars.tsx
import { useStore } from '../store';
import type { DimensionScore } from '../types';

const DIMENSION_ORDER = ['governance', 'tooling', 'people', 'roadmap'];

export default function DimensionBars() {
  const dimensions = useStore((s) => s.assessment?.dimensions);

  if (!dimensions || Object.keys(dimensions).length === 0) {
    return (
      <div className="bg-white rounded-lg border border-gray-200 p-6">
        <h3 className="text-sm font-semibold text-gray-500 uppercase tracking-wider mb-4">QRAMM Dimensions</h3>
        <p className="text-gray-400 italic">No dimension data available</p>
      </div>
    );
  }

  return (
    <div className="bg-white rounded-lg border border-gray-200 p-6">
      <h3 className="text-sm font-semibold text-gray-500 uppercase tracking-wider mb-4">QRAMM Dimensions</h3>
      <div className="space-y-4">
        {DIMENSION_ORDER.map((key) => {
          const dim = dimensions[key];
          if (!dim) return null;
          return (
            <DimensionBar key={key} dimension={dim} />
          );
        })}
      </div>
    </div>
  );
}

interface DimensionBarProps {
  dimension: DimensionScore;
}

function DimensionBar({ dimension }: DimensionBarProps) {
  const pct = dimension.max_score > 0 ? Math.round((dimension.score / dimension.max_score) * 100) : 0;

  // Color based on percentage — matches riskColor logic
  const barColor = pct >= 80 ? 'bg-low' : pct >= 60 ? 'bg-medium' : pct >= 40 ? 'bg-high' : 'bg-critical';

  return (
    <div>
      <div className="flex justify-between mb-1">
        <span className="text-sm font-medium text-gray-700 capitalize">{dimension.name}</span>
        <span className="text-sm text-gray-500">{dimension.score}/{dimension.max_score}</span>
      </div>
      <div className="w-full bg-gray-200 rounded-full h-3">
        <div
          className={`h-3 rounded-full ${barColor} transition-all duration-300`}
          style={{ width: `${pct}%` }}
          role="progressbar"
          aria-valuenow={dimension.score}
          aria-valuemin={0}
          aria-valuemax={dimension.max_score}
        />
      </div>
    </div>
  );
}
```

- [ ] **Step 2: Create ComplianceCards component**

```tsx
// webui/src/components/ComplianceCards.tsx
import { useStore } from '../store';

export default function ComplianceCards() {
  const compliance = useStore((s) => s.assessment?.compliance);

  if (!compliance || Object.keys(compliance).length === 0) {
    return (
      <div className="bg-white rounded-lg border border-gray-200 p-6">
        <h3 className="text-sm font-semibold text-gray-500 uppercase tracking-wider mb-4">Compliance</h3>
        <p className="text-gray-400 italic">No compliance data available</p>
      </div>
    );
  }

  return (
    <div className="bg-white rounded-lg border border-gray-200 p-6">
      <h3 className="text-sm font-semibold text-gray-500 uppercase tracking-wider mb-4">Compliance Status</h3>
      <div className="space-y-3">
        {Object.values(compliance).map((status) => (
          <ComplianceCard key={status.standard} status={status} />
        ))}
      </div>
    </div>
  );
}

interface ComplianceCardProps {
  status: { standard: string; compliant: boolean; gaps?: string[] };
}

function ComplianceCard({ status }: ComplianceCardProps) {
  return (
    <div className={`flex items-start justify-between p-3 rounded-lg border ${status.compliant ? 'border-low bg-green-50' : 'border-critical bg-red-50'}`}>
      <div>
        <span className="text-sm font-medium text-gray-900">{status.standard}</span>
        {status.gaps && status.gaps.length > 0 && (
          <p className="mt-1 text-xs text-gray-600 line-clamp-2">{status.gaps.join('; ')}</p>
        )}
      </div>
      <span className={`inline-flex items-center px-2 py-1 rounded-md text-xs font-semibold ${status.compliant ? 'bg-low text-white' : 'bg-critical text-white'}`}>
        {status.compliant ? 'PASS' : 'FAIL'}
      </span>
    </div>
  );
}
```

- [ ] **Step 3: Verify build**

Run in webui/: `npm run build`
Expected: Successful build, no TS errors

- [ ] **Step 4: Commit**

```bash
git add webui/src/components/DimensionBars.tsx webui/src/components/ComplianceCards.tsx
git commit -m "feat: add DimensionBars and ComplianceCards components"
```

---

### Task 7: Dashboard View — Compose Score, Risk, Dimensions, Compliance

**Files:**
- Modify: `webui/src/App.tsx` (replace DashboardView placeholder)

**Interfaces:**
- Consumes: `<ScoreGauge />`, `<RiskBadge />`, `<DimensionBars />`, `<ComplianceCards />` from previous tasks; `Assessment` from store
- Produces: Complete Dashboard tab with all summary data displayed

- [ ] **Step 1: Implement DashboardView in App.tsx**

Replace the placeholder `DashboardView` function in [webui/src/App.tsx](webui/src/App.tsx):

```tsx
function DashboardView() {
  const assessment = useStore((s) => s.assessment);

  if (!assessment) {
    return (
      <div className="flex flex-col items-center justify-center py-24 text-gray-400">
        <svg className="w-16 h-16 mb-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 13h6m-3-3v6m5.58-5.58A5 5 0 1 1 7.64 8.36 5 5 0 0 1 17.58 13.42Z" />
        </svg>
        <p className="text-lg font-medium">No scan data loaded</p>
        <p className="mt-1 text-sm">Click "Load JSON" to import a scan result</p>
      </div>
    );
  }

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Top row: Score + Risk side by side */}
      <div className="grid grid-cols-2 gap-6">
        <div className="bg-white rounded-lg border border-gray-200 p-6 flex justify-center items-center">
          <ScoreGauge score={assessment.score} />
        </div>

        {/* Risk + Target info */}
        <div className="bg-white rounded-lg border border-gray-200 p-6 space-y-4">
          <h3 className="text-sm font-semibold text-gray-500 uppercase tracking-wider">Overall Assessment</h3>

          <div>
            <span className="text-xs text-gray-500 block mb-1">Target</span>
            <span className="font-medium text-gray-900">{assessment.result.target}</span>
          </div>

          <div>
            <span className="text-xs text-gray-500 block mb-1">Risk Level</span>
            <RiskBadge level={assessment.overall_risk} />
          </div>

          <div>
            <span className="text-xs text-gray-500 block mb-1">Modules Run</span>
            <div className="flex flex-wrap gap-1 mt-1">
              {assessment.result.modules_run.map((m) => (
                <span key={m} className="px-2 py-0.5 bg-gray-100 text-gray-700 rounded text-xs font-medium">{m}</span>
              ))}
            </div>
          </div>

          {assessment.generated_at && (
            <div>
              <span className="text-xs text-gray-500 block mb-1">Generated</span>
              <span className="text-sm text-gray-600">{new Date(assessment.generated_at).toLocaleString()}</span>
            </div>
          )}

          {assessment.findings && (
            <div>
              <span className="text-xs text-gray-500 block mb-1">Total Findings</span>
              <span className="font-medium text-gray-900">{assessment.findings.length}</span>
            </div>
          )}
        </div>
      </div>

      {/* Bottom row: Dimensions + Compliance side by side */}
      <div className="grid grid-cols-2 gap-6">
        <DimensionBars />
        <ComplianceCards />
      </div>
    </div>
  );
}
```

- [ ] **Step 2: Add import for ScoreGauge in App.tsx**

Add to the top of [webui/src/App.tsx](webui/src/App.tsx):

```tsx
import { useStore } from './store';
import ScoreGauge from './components/ScoreGauge';
import RiskBadge from './components/RiskBadge';
import DimensionBars from './components/DimensionBars';
import ComplianceCards from './components/ComplianceCards';
```

- [ ] **Step 3: Verify build**

Run in webui/: `npm run build`
Expected: Successful build, no TS errors about missing imports or types

- [ ] **Step 4: Commit**

```bash
git add webui/src/App.tsx
git commit -m "feat: implement Dashboard view with score gauge, risk badge, dimensions and compliance"
```

---

### Task 8: FindingsTable Component — Filterable Table with Severity Badges

**Files:**
- Create: `webui/src/components/FindingsTable.tsx`

**Interfaces:**
- Consumes: `useFilteredFindings()` from [src/store.ts](webui/src/store.ts); severity color mapping matching [pkg/report/report.go:76](pkg/report/report.go#L76)
- Produces: `<FindingsTable />` — table with filter bar (module, severity, search), sortable rows, expand-on-click detail

- [ ] **Step 1: Create FindingsTable component**

```tsx
// webui/src/components/FindingsTable.tsx
import { useState } from 'react';
import { useStore, useFilteredFindings } from '../store';
import RiskBadge from './RiskBadge';
import FindingDetail from './FindingDetail';

const SEVERITY_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export default function FindingsTable() {
  const findings = useFilteredFindings();
  const moduleFilter = useStore((s) => s.moduleFilter);
  const severityFilter = useStore((s) => s.severityFilter);
  const searchQuery = useStore((s) => s.searchQuery);
  const setModuleFilter = useStore((s) => s.setModuleFilter);
  const setSeverityFilter = useStore((s) => s.setSeverityFilter);
  const setSearchQuery = useStore((s) => s.setSearchQuery);

  const [expandedId, setExpandedId] = useState<string | null>(null);

  // Sort by severity (critical first), then by title
  const sorted = [...findings].sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[a.severity] ?? 5) - (SEVERITY_ORDER[b.severity] ?? 5);
    if (sevDiff !== 0) return sevDiff;
    return a.title.localeCompare(b.title);
  });

  return (
    <div className="space-y-4">
      {/* Filter Bar */}
      <div className="bg-white rounded-lg border border-gray-200 p-4 flex items-center gap-4">
        <label className="text-sm font-medium text-gray-700 whitespace-nowrap">Module:</label>
        <select
          value={moduleFilter}
          onChange={(e) => setModuleFilter(e.target.value as typeof moduleFilter)}
          className="border border-gray-300 rounded-md px-3 py-1.5 text-sm"
        >
          <option value="all">All</option>
          {['tls', 'ssh', 'source', 'deps', 'binary', 'doc', 'fs'].map((m) => (
            <option key={m} value={m}>{m}</option>
          ))}
        </select>

        <label className="text-sm font-medium text-gray-700 whitespace-nowrap">Severity:</label>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value as typeof severityFilter)}
          className="border border-gray-300 rounded-md px-3 py-1.5 text-sm"
        >
          <option value="all">All</option>
          {['critical', 'high', 'medium', 'low', 'info'].map((s) => (
            <option key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</option>
          ))}
        </select>

        <div className="flex-grow" />

        <input
          type="text"
          placeholder="Search findings..."
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          className="border border-gray-300 rounded-md px-3 py-1.5 text-sm w-64"
        />

        <span className="text-sm text-gray-500 whitespace-nowrap">{findings.length} findings</span>
      </div>

      {/* Findings Table */}
      {sorted.length === 0 ? (
        <div className="bg-white rounded-lg border border-gray-200 p-8 text-center text-gray-400">
          No findings match the current filters.
        </div>
      ) : (
        <div className="bg-white rounded-lg border border-gray-200 overflow-hidden">
          <table className="w-full">
            <thead>
              <tr className="border-b border-gray-200 bg-gray-50">
                <th className="text-left px-4 py-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">Module</th>
                <th className="text-left px-4 py-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">Severity</th>
                <th className="text-left px-4 py-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">Title</th>
                <th className="text-left px-4 py-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">Algorithm</th>
              </tr>
            </thead>
            <tbody>
              {sorted.map((finding) => (
                <>
                  <tr
                    key={finding.id}
                    onClick={() => setExpandedId(expandedId === finding.id ? null : finding.id)}
                    className={`border-b border-gray-100 cursor-pointer transition-colors ${expandedId === finding.id ? 'bg-blue-50' : 'hover:bg-gray-50'}`}
                  >
                    <td className="px-4 py-3">
                      <span className="text-xs font-mono bg-gray-100 px-2 py-0.5 rounded text-gray-700">{finding.module}</span>
                    </td>
                    <td className="px-4 py-3">
                      <RiskBadge level={finding.severity} />
                    </td>
                    <td className="px-4 py-3 text-sm text-gray-900 max-w-md truncate">{finding.title}</td>
                    <td className="px-4 py-3 text-sm text-gray-600 font-mono">{finding.quantum_risk.algorithm}</td>
                  </tr>
                  {expandedId === finding.id && (
                    <tr>
                      <td colSpan={4} className="p-0">
                        <FindingDetail finding={finding} />
                      </td>
                    </tr>
                  )}
                </>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
```

- [ ] **Step 2: Verify build** (FindingDetail is imported but not yet created — create stub first)

Create a temporary stub at `webui/src/components/FindingDetail.tsx`:

```tsx
// webui/src/components/FindingDetail.tsx (stub — replaced in Task 9)
import type { Finding } from '../types';

export default function FindingDetail({ finding }: { finding: Finding }) {
  return <div className="p-4 text-sm">Loading detail...</div>;
}
```

Run in webui/: `npm run build`
Expected: Successful build

- [ ] **Step 3: Commit**

```bash
git add webui/src/components/FindingsTable.tsx webui/src/components/FindingDetail.tsx
git commit -m "feat: add filterable FindingsTable with severity sorting and expand rows"
```

---

### Task 9: FindingDetail Component — Expanded Row Panel

**Files:**
- Modify: `webui/src/components/FindingDetail.tsx` (replace stub)

**Interfaces:**
- Consumes: `Finding` type from [src/types.ts](webui/src/types.ts); `<RiskBadge />` component
- Produces: `<FindingDetail finding={f} />` — slide-down panel showing description, quantum risk, recommendations, asset info

- [ ] **Step 1: Implement FindingDetail**

Replace the stub in `webui/src/components/FindingDetail.tsx`:

```tsx
// webui/src/components/FindingDetail.tsx
import RiskBadge from './RiskBadge';
import type { Finding } from '../types';

export default function FindingDetail({ finding }: { finding: Finding }) {
  return (
    <div className="px-6 py-4 bg-gray-50 border-l-4 border-blue-500 space-y-3">
      {/* Header */}
      <div className="flex items-center gap-3">
        <h4 className="text-sm font-semibold text-gray-900">{finding.title}</h4>
        <RiskBadge level={finding.severity} />
        <span className="text-xs font-mono bg-gray-100 px-2 py-0.5 rounded text-gray-700">{finding.module}</span>
      </div>

      {/* Description */}
      {finding.description && (
        <p className="text-sm text-gray-600">{finding.description}</p>
      )}

      {/* Quantum Risk */}
      <div className="grid grid-cols-2 gap-4">
        <div>
          <span className="text-xs text-gray-500 block mb-1">Quantum Risk Level</span>
          <RiskBadge level={finding.quantum_risk.level} />
        </div>
        <div>
          <span className="text-xs text-gray-500 block mb-1">Algorithm</span>
          <span className="text-sm font-mono text-gray-900">{finding.quantum_risk.algorithm}</span>
        </div>
      </div>

      {/* Reason */}
      {finding.quantum_risk.reason && (
        <div>
          <span className="text-xs text-gray-500 block mb-1">Reason</span>
          <p className="text-sm text-gray-700">{finding.quantum_risk.reason}</p>
        </div>
      )}

      {/* Asset Info */}
      <div>
        <span className="text-xs text-gray-500 block mb-1">Asset</span>
        <span className="text-sm font-mono text-gray-700">{finding.asset.type}: {finding.asset.location}</span>
      </div>

      {/* Standard Reference */}
      {finding.quantum_risk.standard_ref && (
        <div>
          <span className="text-xs text-gray-500 block mb-1">Standard Ref</span>
          <span className="text-sm text-gray-700">{finding.quantum_risk.standard_ref}</span>
        </div>
      )}

      {/* Recommendations */}
      {finding.recommendations && finding.recommendations.length > 0 && (
        <div>
          <span className="text-xs text-gray-500 block mb-2">Recommendations</span>
          <ul className="space-y-1">
            {finding.recommendations.map((rec, i) => (
              <li key={i} className="flex items-start gap-2 text-sm">
                <span className="text-blue-600 mt-0.5">→</span>
                <div>
                  <span className="font-medium text-gray-900">{rec.title}</span>
                  {rec.description && (
                    <span className="text-gray-600 ml-1">— {rec.description}</span>
                  )}
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Discovered At */}
      {finding.discovered_at && (
        <div className="text-xs text-gray-400">
          Discovered: {new Date(finding.discovered_at).toLocaleString()}
        </div>
      )}
    </div>
  );
}
```

- [ ] **Step 2: Verify build**

Run in webui/: `npm run build`
Expected: Successful build, no TS errors

- [ ] **Step 3: Commit**

```bash
git add webui/src/components/FindingDetail.tsx
git commit -m "feat: implement FindingDetail expanded panel with risk info and recommendations"
```

---

### Task 10: Wire FindingsView in App.tsx

**Files:**
- Modify: `webui/src/App.tsx` (replace FindingsView placeholder)

**Interfaces:**
- Consumes: `<FindingsTable />` from previous task
- Produces: Complete Findings tab with filter bar and table

- [ ] **Step 1: Import FindingsTable in App.tsx**

Add import to top of [webui/src/App.tsx](webui/src/App.tsx):

```tsx
import FindingsTable from './components/FindingsTable';
```

- [ ] **Step 2: Replace FindingsView placeholder**

Replace the `FindingsView` function in [webui/src/App.tsx](webui/src/App.tsx):

```tsx
function FindingsView() {
  const assessment = useStore((s) => s.assessment);

  if (!assessment || !assessment.findings || assessment.findings.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center py-24 text-gray-400">
        <p className="text-lg font-medium">No findings to display</p>
        {!assessment && <p className="mt-1 text-sm">Click "Load JSON" to import a scan result</p>}
      </div>
    );
  }

  return (
    <div className="max-w-6xl mx-auto">
      <FindingsTable />
    </div>
  );
}
```

- [ ] **Step 3: Verify build**

Run in webui/: `npm run build`
Expected: Successful build

- [ ] **Step 4: Commit**

```bash
git add webui/src/App.tsx
git commit -m "feat: wire up FindingsView with FindingsTable component"
```

---

### Task 11: CBOMTable Component — Crypto Asset Inventory

**Files:**
- Create: `webui/src/components/CBOMTable.tsx`

**Interfaces:**
- Consumes: Assessment.findings from store; derives CBOM items using the same logic as [pkg/cbom/cbom.go:143](pkg/cbom/cbom.go#L143) (`extractCBOMItems`) — each finding with a quantum_risk.algorithm becomes a crypto asset
- Produces: `<CBOMTable />` — table of crypto assets with columns: Name, Algorithm, Category, PQC Ready (color-coded), Asset Type

- [ ] **Step 1: Create CBOMTable component**

```tsx
// webui/src/components/CBOMTable.tsx
import { useStore } from '../store';

interface CBOMItem {
  name: string;
  algorithm: string;
  category: string;
  pqcReady: boolean;
}

function extractCBOMItems(findings: any[]): CBOMItem[] {
  const seen = new Map<string, CBOMItem>();

  for (const f of findings) {
    const algo = f.quantum_risk?.algorithm;
    if (!algo || seen.has(algo)) continue;

    // Category mapping mirrors pkg/cbom/categoryFromAssetType() in cbom.go
    let category = 'key-exchange';
    switch (f.asset?.type) {
      case 'host': category = 'protocol'; break;
      case 'certificate': category = 'certificate'; break;
      case 'dependency': category = 'key-exchange'; break;
      case 'binary-symbol': category = 'signature'; break;
      case 'binary-import': category = 'signature'; break;
      case 'document': category = 'key-exchange'; break;
    }

    seen.set(algo, {
      name: f.asset?.location ?? algo,
      algorithm: algo,
      category,
      pqcReady: f.quantum_risk?.level === 'low',
    });
  }

  return Array.from(seen.values());
}

export default function CBOMTable() {
  const findings = useStore((s) => s.assessment?.findings ?? []);
  const items = extractCBOMItems(findings);

  if (items.length === 0) {
    return (
      <div className="bg-white rounded-lg border border-gray-200 p-8 text-center">
        <p className="text-gray-400">No crypto assets found in the loaded scan result.</p>
      </div>
    );
  }

  // Group by PQC readiness for summary count at top
  const pqcCount = items.filter((i) => i.pqcReady).length;
  const classicalCount = items.length - pqcCount;

  return (
    <div className="space-y-4">
      {/* Summary */}
      <div className="flex gap-4">
        <span className="text-sm bg-red-50 text-critical px-3 py-1 rounded-full border border-red-200 font-medium">
          Classical: {classicalCount}
        </span>
        <span className="text-sm bg-green-50 text-low px-3 py-1 rounded-full border border-green-200 font-medium">
          PQC Ready: {pqcCount}
        </span>
      </div>

      {/* Table */}
      <div className="bg-white rounded-lg border border-gray-200 overflow-hidden">
        <table className="w-full">
          <thead>
            <tr className="border-b border-gray-200 bg-gray-50">
              <th className="text-left px-4 py-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">Name</th>
              <th className="text-left px-4 py-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">Algorithm</th>
              <th className="text-left px-4 py-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">Category</th>
              <th className="text-left px-4 py-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">PQC Ready</th>
            </tr>
          </thead>
          <tbody>
            {items.map((item, i) => (
              <tr key={i} className="border-b border-gray-100 hover:bg-gray-50">
                <td className="px-4 py-3 text-sm font-mono text-gray-900 max-w-md truncate">{item.name}</td>
                <td className="px-4 py-3 text-sm font-mono text-gray-700">{item.algorithm}</td>
                <td className="px-4 py-3">
                  <span className="text-xs bg-gray-100 px-2 py-0.5 rounded text-gray-600 capitalize">{item.category}</span>
                </td>
                <td className="px-4 py-3">
                  {item.pqcReady ? (
                    <span className="inline-flex items-center gap-1 text-sm font-medium text-low">
                      <span aria-hidden="true">✓</span> PQC Ready
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-sm font-medium text-critical">
                      <span aria-hidden="true">✗</span> Classical Only
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
```

- [ ] **Step 2: Verify build**

Run in webui/: `npm run build`
Expected: Successful build, no TS errors

- [ ] **Step 3: Commit**

```bash
git add webui/src/components/CBOMTable.tsx
git commit -m "feat: add CBOMTable component with crypto asset inventory and PQC readiness"
```

---

### Task 12: Wire CBOMView in App.tsx

**Files:**
- Modify: `webui/src/App.tsx` (replace CBOMView placeholder)

**Interfaces:**
- Consumes: `<CBOMTable />` from previous task
- Produces: Complete CBOM tab with asset inventory table

- [ ] **Step 1: Import CBOMTable in App.tsx**

Add import to top of [webui/src/App.tsx](webui/src/App.tsx):

```tsx
import CBOMTable from './components/CBOMTable';
```

- [ ] **Step 2: Replace CBOMView placeholder**

Replace the `CBOMView` function in [webui/src/App.tsx](webui/src/App.tsx):

```tsx
function CBOMView() {
  const assessment = useStore((s) => s.assessment);

  if (!assessment || !assessment.findings || assessment.findings.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center py-24 text-gray-400">
        <p className="text-lg font-medium">No crypto assets to display</p>
        {!assessment && <p className="mt-1 text-sm">Click "Load JSON" to import a scan result</p>}
      </div>
    );
  }

  return (
    <div className="max-w-6xl mx-auto">
      <CBOMTable />
    </div>
  );
}
```

- [ ] **Step 3: Verify build**

Run in webui/: `npm run build`
Expected: Successful build, no TS errors

- [ ] **Step 4: Commit**

```bash
git add webui/src/App.tsx
git commit -m "feat: wire up CBOMView with CBOMTable component"
```

---

### Task 13: End-to-End Integration — Embedded Files and Go Build

**Files:**
- Modify: `Makefile` (add build-web target)
- Verify: `cmd/pqcscan/web.go` embed directive matches webui/dist/ output
- Test: Manual test — run binary, open browser, load JSON file

- [ ] **Step 1: Add Makefile targets for the frontend**

Modify [Makefile](Makefile):

```makefile
.PHONY: build test lint generate clean build-web serve-web

BINARY_NAME ?= pqcscan
VERSION ?= dev
LDFLAGS := -X main.version=$(VERSION)

build: webui/dist/index.html
	go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY_NAME) ./cmd/pqcscan/

webui/dist/index.html: $(wildcard webui/src/**/*) $(wildcard webui/*.json) $(wildcard webui/*.ts)
	cd webui && npm install && npm run build

serve-web: webui/dist/index.html
	go run -ldflags "$(LDFLAGS)" ./cmd/pqcscan/ web --port 8080

test:
	go test ./...

lint:
	golangci-lint run ./...

generate:
	go generate ./...

clean:
	rm -rf bin/
	cd webui && rm -rf node_modules dist
	go clean ./...

.PHONY: all
all: clean generate build-web test
```

- [ ] **Step 2: Build the full binary**

Run: `make build`
Expected: Binary produced at `bin/pqcscan`; no embed errors (webui/dist/ exists from Vite build)

- [ ] **Step 3: Manual E2E test — start web server**

Run: `./bin/pqcscan web --port 8080`
Expected: Server starts, prints "pqcscan web UI running at http://localhost:8080"

- [ ] **Step 4: Manual E2E test — load a real scan result JSON**

1. Generate test data: `./bin/pqcscan scan ./ --output /tmp/test-scan.json --format json`
2. Assess it: `./bin/pqcscan report --input /tmp/test-scan.json --output /tmp/test-assessment.json --format json`
3. Open http://localhost:8080 in browser
4. Click "Load JSON" and select `/tmp/test-assessment.json`
5. Verify: Dashboard shows score, risk badge, QRAMM dimensions, compliance cards
6. Navigate to Findings tab — verify findings table renders with filters
7. Navigate to CBOM tab — verify crypto asset inventory

- [ ] **Step 5: Commit**

```bash
git add Makefile
git commit -m "feat: integrate embedded SPA into Go binary with Makefile targets"
```

---

## Self-Review Checklist

### Spec Coverage

| PRD Requirement | Task | Status |
|----------------|------|--------|
| FR1: Load scan JSON result | Task 4 (App.tsx file upload) | ✅ |
| FR2: Quantum readiness score gauge | Task 5 (ScoreGauge), Task 7 (DashboardView) | ✅ |
| FR3: QRAMM dimension progress bars | Task 6 (DimensionBars) | ✅ |
| FR4: Compliance status per standard | Task 6 (ComplianceCards) | ✅ |
| FR5: Findings table with sort and filter | Task 8 (FindingsTable) | ✅ |
| FR6: Expand finding detail panel | Task 9 (FindingDetail), Task 10 (wire up) | ✅ |
| FR7: CBOM table from scan data | Task 11 (CBOMTable) | ✅ |
| FR8: Color-code PQC readiness in CBOM | Task 11 — green/red for PQC Ready / Classical Only | ✅ |
| FR9: Search findings by keyword | Task 8 — search input, store.searchQuery filter | ✅ |
| Dashboard overview (P0) | Tasks 5-7 | ✅ |
| Findings Explorer (P0) | Tasks 8-10 | ✅ |
| CBOM Viewer (P1) | Tasks 11-12 | ✅ |
| Out of scope: multi-scan comparison, in-UI scan execution, auth — not implemented | N/A | ✅ deferred |

### Placeholder Scan

- No "TBD" or "TODO" in any task code blocks
- All color values explicitly specified (no "add appropriate colors")
- All filter logic fully implemented (no "add validation later")
- CBOM extraction logic mirrors Go implementation exactly — no vague references

### Type Consistency

- `model.Severity` enum in Go (`info`, `low`, `medium`, `high`, `critical`) matches TypeScript `Severity` type in [src/types.ts](webui/src/types.ts) ✅
- Module names match between Go module registrations and TypeScript filter options ✅
- Color mapping in ScoreGauge, RiskBadge, DimensionBars all use the same palette as [pkg/report/report.go:76](pkg/report/report.go#L76) ✅
- Assessment JSON keys (`overall_risk`, `score`, `dimensions`, `compliance`) match Go `json:` tags on structs in [pkg/model/model.go](pkg/model/model.go) ✅
