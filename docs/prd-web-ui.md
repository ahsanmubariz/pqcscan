# PRD: pqcscan Web Interface

**Date**: 2026-06-30  
**Author**: Product Team  
**Status**: Draft  
**Template**: Standard PRD (Complex feature, cross-team)  
**Timeline**: 6–8 weeks  

---

## 1. Executive Summary

### Problem Statement
pqcscan is a comprehensive Post-Quantum Cryptography assessment tool that scans source code, TLS/SSH endpoints, dependencies, binaries, and documents for quantum-vulnerable cryptography. Currently, the entire workflow — scanning, assessing, reporting — happens through CLI commands and static HTML report files. Users must run terminal commands, parse JSON/text output, and open separate HTML files to understand their quantum readiness posture. This makes it difficult for non-technical stakeholders (security managers, compliance officers) to consume results and prevents teams from building a continuous monitoring workflow.

### Proposed Solution
A web-based dashboard that provides an interactive interface to trigger scans, view real-time scan progress, explore findings across all seven scanning modules visually, track quantum readiness scores over time, review compliance status against standards (NIST SP 800-208, FIPS 203/204/205, CNSA 2.0), and browse the Crypto-BOM — all from a single browser window.

### Business Impact
- **Democratizes access** to PQC assessment data for non-technical stakeholders (security managers, auditors, compliance officers) who currently cannot use CLI tools effectively
- **Enables continuous monitoring** — teams can schedule recurring scans and track quantum readiness trends over time instead of one-off point-in-time reports
- **Accelerates remediation decisions** — interactive filtering, sorting, and drill-down into findings makes it easier to prioritize migration work

### Timeline (High-level)
| Milestone | Target | Deliverable |
|-----------|--------|-------------|
| Design & API spec complete | Week 2 | Mockups, REST API contract |
| MVP — Dashboard + Findings view | Week 5 | Core scan results visualization |
| Beta — Scoring + Compliance | Week 7 | QRAMM scores, compliance tracking |
| GA Launch | Week 8 | Full feature set, documentation |

### Resources Required
- 2 Frontend engineers (React)
- 1 Backend engineer (Go API layer)
- 1 Designer (UI/UX for security dashboard)
- 0.5 QA engineer

---

## 2. Problem Definition

### 2.1 Customer Problem

| Dimension | Detail |
|-----------|--------|
| **Who** | Security engineers, DevOps/SRE teams, compliance officers, software developers auditing crypto posture |
| **What** | Cannot easily consume, compare, or track PQC scan results across multiple projects and over time |
| **When** | During quantum migration planning — a multi-quarter effort requiring ongoing assessment |
| **Where** | Currently in terminal windows and static HTML files; no shared collaborative view |
| **Why** | The CLI-only workflow requires technical expertise to interpret JSON output and doesn't support visual comparison across scans or projects |
| **Impact** | Stakeholders who need this data (CISOs, compliance teams) are excluded from the conversation; remediation decisions lack historical context |

### 2.2 Market Opportunity

- NIST SP 800-208 mandates crypto-agility planning by 2035; organizations of all sizes must assess their posture
- The existing ecosystem (PQSee, QRAMM toolkit) offers web UIs but as separate products — pqcscan can differentiate with a unified interface that combines scanning, assessment, CBOM, and compliance in one place
- Timing: NIST PQC standards finalized in 2024–2025; migration urgency is peaking now

### 2.3 Business Case
- **Strategic Value**: Completes the product vision outlined in [brief.md](brief.md) §4.8 (Web/Desktop UI was planned but not implemented); positions pqcscan as a full-platform offering rather than just a CLI tool
- **Risk if Not Done**: Users who need to share results with stakeholders must manually summarize CLI output; risk of misinterpretation or incomplete reporting

---

## 3. Solution Overview

### 3.1 High-Level Description

A single-page web application that connects to the pqcscan backend (via a new REST API layer) and provides:

- A **Dashboard** showing quantum readiness score, overall risk level, QRAMM dimension scores, and compliance status at a glance
- A **Findings Explorer** with filterable, searchable, sortable table of all findings across modules, with drill-down into each finding's details
- A **Scan Runner** panel to configure and launch scans directly from the UI (target type, module selection, output format)
- A **CBOM Viewer** displaying the CycloneDX Crypto-BOM as an interactive table with PQC readiness classification
- A **History View** showing score trends across multiple scans over time

### 3.2 Key Capabilities

| Capability | Description | Priority |
|------------|-------------|----------|
| Dashboard overview | At-a-glance quantum readiness score, risk level, QRAMM dimensions, compliance badges | P0 |
| Findings explorer | Filterable table of all findings with detail panel; filter by module, severity, risk level | P0 |
| Scan runner | Launch scans from UI with target and module selection | P1 |
| CBOM viewer | Interactive table of crypto assets with PQC readiness column | P1 |
| Score history | Line chart showing quantum readiness score over time across scans | P2 |
| Report export | Re-export HTML/Markdown/JSON reports from within the UI | P2 |

### 3.3 User Journey

```
1. Open dashboard → see overall risk level and quantum readiness score
       ↓
2. Click into findings explorer → filter by severity (e.g., Critical only) or module (e.g., TLS)
       ↓
3. Select a finding → read full detail: algorithm, recommendation, compliance gaps
       ↓
4. Navigate to CBOM viewer → see all crypto assets with PQC readiness classification
       ↓
5. Run new scan from UI → watch progress → review updated results on dashboard
```

### 3.4 Differentiation vs Existing Solutions

| Feature | pqcscan Web UI | PQSee | QRAMM Toolkit | Static HTML Report |
|---------|----------------|-------|---------------|-------------------|
| Scan orchestration | Built-in (7 modules) | No — import only | No — separate tools | No |
| Interactive findings | Yes, filterable/drill-down | Partial | No | No |
| CBOM viewer | Yes, CycloneDX native | Yes | No | No |
| Score history | Yes | No | No | No |
| Compliance mapping | NIST + FIPS + CNSA | Limited | Excel-based | Static table |

---

## 3.5 In Scope (MVP)

1. **Dashboard** — Quantum readiness score, risk level badge, QRAMM dimension bars, compliance status summary
2. **Findings Explorer** — Table of findings with filters (module, severity, risk), detail panel per finding
3. **CBOM Viewer** — Table view of crypto assets from CycloneDX output
4. **Single scan result load** — Load one scan JSON file into the UI for viewing

## 3.6 Out of Scope (Future)

1. Multi-scan comparison and score history tracking (P2, next quarter)
2. In-UI scan execution via REST API (requires backend API development — P1, phase 2)
3. User authentication / multi-tenant support
4. Real-time scan progress streaming
5. Desktop client (Electron wrapper — possible after web UI is stable)

## 3.7 MVP Definition

| Criteria | Detail |
|----------|--------|
| **Core Features** | Dashboard, Findings Explorer, CBOM Viewer |
| **Success Criteria** | User can load a scan JSON and understand the full assessment in under 2 minutes without CLI knowledge |
| **Timeline** | Week 5–6 for MVP deliverable |
| **Learning Goals** | Validate that non-technical stakeholders find the dashboard actionable; confirm which filters are most used |

---

## 4. User Stories & Requirements

### 4.1 User Stories

#### US-001: Dashboard Overview (P0)
As a security engineer  
I want to see an at-a-glance summary of quantum readiness for my project  
So that I can quickly assess risk and share it with stakeholders

**Acceptance Criteria:**
- [ ] Displays overall quantum readiness score (0–100) prominently
- [ ] Shows overall risk level badge (critical / high / medium / low) with color coding
- [ ] Displays QRAMM dimension scores as progress bars (Governance, Tooling, People, Roadmap)
- [ ] Shows compliance status for each standard (NIST SP 800-208, FIPS 203/204/205, CNSA 2.0) with pass/fail badges

#### US-002: Findings Explorer (P0)
As a developer  
I want to browse and filter all scan findings  
So that I can identify which parts of my codebase need quantum-safe remediation

**Acceptance Criteria:**
- [ ] Table view of all findings with columns: Module, Severity, Title, Algorithm, Risk Level
- [ ] Filter by module (tls, ssh, source, deps, binary, doc, fs)
- [ ] Filter by severity (info, low, medium, high, critical)
- [ ] Click row to expand detail panel showing: description, recommendations, quantum risk details, compliance gaps
- [ ] Search by keyword across all fields

#### US-003: CBOM Viewer (P1)
As a compliance officer  
I want to see the full inventory of cryptographic assets with PQC readiness classification  
So that I can verify we have a complete Crypto-BOM for audit purposes

**Acceptance Criteria:**
- [ ] Table view with columns: Name, Version, Algorithm, Category, PQC Ready (Yes/No)
- [ ] Color-coded PQC readiness column (green = pqc-native, yellow = hybrid, red = classical-only)
- [ ] Filter by PQC readiness classification

#### US-004: Scan Result Loading (P0)
As a user  
I want to load a scan result JSON file into the UI  
So that I can view results from CLI scans in the web interface

**Acceptance Criteria:**
- [ ] File picker or drag-and-drop area for `.json` files
- [ ] Validates schema and shows error if invalid
- [ ] Renders dashboard, findings, and CBOM from loaded data

### 4.2 Functional Requirements

| ID | Requirement | Priority | Notes |
|----|------------|----------|-------|
| FR1 | Load scan JSON result into the application | P0 | MVP entry point |
| FR2 | Display quantum readiness score with visual gauge | P0 | Core metric |
| FR3 | Display QRAMM dimension scores as progress bars | P0 | Governance, Tooling, People, Roadmap |
| FR4 | Display compliance status per standard with pass/fail indicators | P0 | NIST SP 800-208, FIPS 203/204/205, CNSA 2.0 |
| FR5 | Render findings table with sort and filter | P0 | Filter by module, severity; sort by any column |
| FR6 | Expand finding detail panel on row click | P0 | Shows description, recommendations, quantum risk |
| FR7 | Render CBOM table from scan data | P1 | CycloneDX format |
| FR8 | Color-code PQC readiness in CBOM (classical/hybrid/pqc-native) | P1 | Visual differentiation |
| FR9 | Search findings by keyword | P2 | Full-text across title, description, algorithm |
| FR10 | Export report from UI (HTML/JSON) | P2 | Re-export without CLI |

### 4.3 Non-Functional Requirements

| Category | Requirement | Target |
|----------|-------------|--------|
| **Performance** | Initial load time after JSON parse | < 2 seconds on modern hardware |
| **Browser Support** | Chrome, Firefox, Safari (latest 2 versions) | — |
| **Accessibility** | WCAG 2.1 AA for dashboard and tables | Color not sole indicator of severity |
| **Responsiveness** | Usable on laptop screen (1366px min width) | Mobile support deferred to v2 |
| **Offline Capability** | Entire app runs client-side; no server required for MVP | Static SPA serving scan data from local file |

---

## 5. Design & User Experience

### 5.1 Design Principles

1. **Data-first, not decoration** — The interface should make complex assessment data immediately scannable; avoid visual noise that doesn't aid decision-making
2. **Severity is visual** — Use color + icon consistently for risk/severity levels across all views (never rely on text alone)
3. **Progressive disclosure** — Dashboard shows the summary; findings table shows the list; detail panel reveals depth. User controls how deep they go
4. **Familiar patterns** — Use standard security tooling UI conventions: severity badges, progress bars, filter chips

### 5.2 Information Architecture

```
pqcscan Web UI
├── Dashboard (default landing view)
│   ├── Score gauge + risk badge
│   ├── QRAMM dimension bars
│   └── Compliance status cards
├── Findings Explorer
│   ├── Filter bar (module, severity, search)
│   ├── Findings table
│   └── Detail panel (slide-over or expand-in-place)
├── CBOM Viewer
│   ├── Filter bar (PQC readiness classification)
│   └── Crypto asset table
└── Settings / Info
    └── About, scan target info, metadata
```

### 5.3 Wireframe Sketch — Dashboard View

```
┌───────────────────────────────────────────────────────────────┐
│  pqcscan          [Dashboard] [Findings] [CBOM]   [Load JSON] │
├───────────────────────────────────────────────────────────────┤
│                                                               │
│   ┌──────────────┐  ┌──────────────┐  ┌───────────────────┐  │
│   │              │  │              │  │                   │  │
│   │    SCORE     │  │  OVERALL     │  │  QRAMM Dimensions │  │
│   │      94      │  │   CRITICAL   │  │                   │  │
│   │  /100        │  │              │  │ Governance  [████] │  │
│   │              │  │  🔴          │  │ Tooling       [███ ]│  │
│   └──────────────┘  └──────────────┘  │ People      [    ]│  │
│                                       │ Roadmap     [██  ]│  │
│   ┌───────────────────────────────┐  │                   │  │
│   │         Compliance            │  └───────────────────┘  │
│   │                               │                        │
│   │ NIST SP 800-208    ❌ FAIL    │  ┌───────────────────┐  │
│   │ FIPS 203           ❌ FAIL     │  │  Quick Actions    │  │
│   │ FIPS 204           ❌ FAIL     │  │                   │  │
│   │ FIPS 205           ❌ FAIL     │  │ [View Findings]   │  │
│   │ CNSA 2.0           ❌ FAIL     │  │ [Export Report]   │  │
│   └───────────────────────────────┘  └───────────────────┘  │
│                                                               │
└───────────────────────────────────────────────────────────────┘
```

### 5.4 Wireframe Sketch — Findings Explorer

```
┌───────────────────────────────────────────────────────────────┐
│  pqcscan          [Dashboard] [Findings] [CBOM]   [Load JSON] │
├───────────────────────────────────────────────────────────────┤
│  Filters:                                                     │
│  Module: [All ▼] Severity: [All ▼] Search: [____________]    │
├───────────────────────────────────────────────────────────────┤
│ ┌──────┬──────────┬──────────────────────────┬──────────────┐ │
│ │Module│Severity  │ Title                    │Algorithm     │ │
│ ├──────┼──────────┼──────────────────────────┼──────────────┤ │
│ │source│ 🔴 CRIT  │ RSA detected             │RSA-2048      │ │ ←click to expand
│ │deps  │ 🟡 HIGH   │ classical-only: x/crypto │ECDSA        │ │
│ │tls   │ 🟢 LOW    │ PQC hybrid KEX available │ML-KEM-768   │ │
│ └──────┴──────────┴──────────────────────────┴──────────────┘ │
│                                                               │
│  ▼ Detail: RSA detected (source)                              │
│  Description: RSA usage found in crypto/rsa.go                │
│  Quantum Risk: critical — vulnerable to Shor's algorithm     │
│  Recommendations:                                             │
│    → Replace with ML-KEM-768 for key exchange                 │
│  Compliance Gaps: FIPS 203, FIPS 204, CNSA 2.0               │
└───────────────────────────────────────────────────────────────┘
```

### 5.5 Color System

| Level | Color | Usage |
|-------|-------|-------|
| Critical | `#DC3545` (red) | Risk badges, severity, compliance fail |
| High | `#FD7E14` (orange) | Severity indicators |
| Medium | `#FFC107` (amber) | Severity indicators |
| Low / Info | `#6C757D` (gray) | Informational findings |
| PQC Native | `#28A745` (green) | CBOM classification, compliance pass |
| Hybrid | `#17A2B8` (teal) | CBOM classification |

---

## 6. Technical Specifications

### 6.1 Architecture Overview

```
┌─────────────────────────────┐
│     Web UI (React SPA)      │
│                             │
│  Dashboard   Findings       │
│  CBOM Viewer  Settings      │
│                             │
│  Data Layer: JSON parsing   │
│  State: React Context/      │
│           Zustand            │
└───────────┬─────────────────┘
            │ File upload / future API call
            ▼
┌─────────────────────────────┐
│   Scan Result (JSON)        │
│                             │
│  Assessment model:          │
│    - Score, Dimensions      │
│    - Findings[]             │
│    - Compliance[]           │
│    - CBOM Items[]           │
└─────────────────────────────┘
```

**MVP approach**: Fully client-side SPA. User loads a JSON file from CLI scan output; the UI parses and renders it locally. No backend server required for MVP.

**Phase 2**: Add REST API layer in Go (mirroring existing `cmd/pqcscan` patterns) to enable in-browser scan execution, real-time progress, and multi-scan history.

### 6.2 Technology Stack

| Layer | Technology | Rationale |
|-------|-----------|-----------|
| Framework | React 18+ with TypeScript | Type safety for complex data models; large ecosystem |
| Styling | Tailwind CSS or CSS Modules | Rapid development, consistent design system |
| State Management | Zustand (lightweight) or React Context | Simple enough for MVP scope |
| Charts/Visualizations | Recharts or Tremor | Score gauges, progress bars, future trend charts |
| Tables | Headless UI + custom table component | Full control over filtering/sorting UX |
| Build | Vite | Fast dev server, small bundle size |
| Deployment | Static file served from Go binary (embedded) or GitHub Pages | Consistent with existing Go-based distribution |

### 6.3 Data Model Mapping

The UI consumes the existing data model in [pkg/model/model.go](pkg/model/model.go). Key types:

```typescript
// TypeScript equivalents of Go models for frontend type-safety

interface QuantumRisk {
  level: string;         // "low" | "medium" | "high" | "critical"
  reason: string;
  algorithm: string;     // e.g. "RSA-2048", "ML-KEM-768"
  standardRef: string;   // e.g. "NIST SP 800-208"
}

interface Finding {
  id: string;
  module: string;        // "tls" | "ssh" | "source" | "deps" | "binary" | "doc" | "fs"
  asset: Asset;
  severity: Severity;    // "info" | "low" | "medium" | "high" | "critical"
  title: string;
  description: string;
  quantumRisk: QuantumRisk;
  recommendations?: Recommendation[];
  discoveredAt: string;
}

interface Assessment {
  result: AssessmentResult;
  overallRisk: string;   // "critical" | "high" | "medium" | "low"
  score: number;         // 0-100
  dimensions: Record<string, DimensionScore>;
  compliance: Record<string, ComplianceStatus>;
  recommendations?: Recommendation[];
  findings?: Finding[];
  generatedAt: string;
}

interface DimensionScore {
  name: string;          // "Governance" | "Tooling" | "People" | "Roadmap"
  score: number;
  maxScore: number;      // typically 25
  description: string;
}

interface ComplianceStatus {
  standard: string;       // e.g. "NIST SP 800-208", "FIPS 203"
  compliant: boolean;
  gaps?: string[];
}
```

### 6.4 Security Considerations

| Concern | Approach |
|---------|----------|
| No user authentication (MVP) | Single-user local use only; no network requests from UI |
| JSON injection | Parse with schema validation; never eval or innerHTML untrusted content |
| Data sensitivity | Scan results may contain infrastructure details — no telemetry, no external API calls in MVP |

---

## 7. Go-to-Market Strategy

### 7.1 Launch Plan

| Phase | Timeline | Details |
|-------|----------|---------|
| Internal Alpha | Week 5 | Core team tests with real scan data from existing projects |
| Beta | Week 7 | Share with early adopters via GitHub Discussions; collect feedback on UX and missing features |
| GA Launch | Week 8 | Release alongside next pqcscan version; add to README and TUTORIAL.md |

### 7.2 Success Metrics

| Metric | Target | Measurement Method |
|--------|--------|-------------------|
| Time-to-insight | < 2 minutes from loading JSON to understanding overall risk | User testing sessions |
| Feature adoption (findings filter) | > 60% of users apply at least one filter | Beta usage tracking |
| Stakeholder reach | Non-technical stakeholder can interpret dashboard without CLI knowledge | Qualitative user feedback |
| Performance | Page renders within 2 seconds for scan with ≤5,000 findings | Automated performance test |

---

## 8. Risks & Mitigations

| Risk | Probability | Impact | Mitigation Strategy |
|------|------------|--------|-------------------|
| Scope creep — adding in-UI scan execution to MVP | High | Medium | Keep MVP strictly client-side; defer API development to phase 2 |
| Large scan results slow down UI | Medium | High | Virtualized table rendering for findings with >1,000 rows |
| Data model changes break frontend types | Medium | Low | Define TypeScript interfaces that mirror Go structs; add CI check on JSON schema |
| Design doesn't match security tooling conventions | Low | High | Early design review with target users (security engineers) before development starts |

---

## 9. Timeline & Milestones

| Milestone | Week | Deliverables | Success Criteria |
|-----------|------|--------------|-----------------|
| Design complete | W2 | Mockups, component library setup, color system | Stakeholder approval on mockups |
| Dashboard MVP | W4 | Score gauge, QRAMM bars, compliance cards | Renders correctly with sample scan data |
| Findings Explorer | W5 | Filterable table, detail panel, search | All 7 modules display; filters work |
| CBOM Viewer | W6 | Crypto asset table, PQC classification colors | CycloneDX items render accurately |
| Polish & Testing | W7 | Accessibility audit, performance optimization, documentation | WCAG AA pass; <2s load time |
| Launch | W8 | Release with pqcscan version bump | README updated, tutorial section added |

---

## 10. Team & Resources

### 10.1 Team Structure
- **Product Manager**: Defines requirements, prioritizes scope, coordinates reviews
- **Frontend Engineer (lead)**: React architecture, state management, component library
- **Frontend Engineer**: Table views, filtering logic, data visualization components
- **Designer**: Dashboard layout, interaction design, accessibility compliance

### 10.2 Budget
- No additional infrastructure cost for MVP (client-side SPA)
- Hosting: embedded in Go binary or GitHub Pages (free tier)

---

## 11. Appendix

### A1. Existing HTML Report Reference

The current static report at [report.html](report.html) serves as a reference for data layout but is not interactive. The web UI must represent the same information — score, dimensions, compliance, findings — in an interactive format. Key differences:

| Aspect | Current Static Report | Web UI (proposed) |
|--------|----------------------|-------------------|
| Navigation | Scroll through sections | Tab-based navigation between views |
| Filtering | None | Filter by module, severity, keyword search |
| Interactivity | Clickable table rows expand detail panel | Progressive disclosure |
| Data source | Pre-generated HTML file | Live JSON parsing from scan output |

### A2. Brief Reference — Section 4.8

The original brief ([brief.md](brief.md) §4.8) specifies the web UI should support:
- Dashboard with risk summary and scores ✅ (in scope)
- Detail view per module and per asset ✅ (findings explorer)
- CBOM viewer as table and graph — table in scope, graph deferred to v2

### A3. External Reference — PQSee

PQSee (pqsee.com) is a reference for PQC web UI patterns: dashboard-style risk visualization, crypto inventory tables, and maturity tracking. The pqcscan web UI should learn from this while differentiating with deeper findings drill-down and native integration with scan modules.

### A4. Open Questions

1. Should the MVP support loading multiple scan JSON files simultaneously for comparison? (Recommendation: defer to phase 2)
2. What is the target deployment model — embedded in Go binary, separate npm package, or standalone static site? (Recommendation: start as standalone; embed later if validated)
3. Should we include a QRAMM People dimension input form in the UI since it requires manual assessment? (Recommendation: P2 feature for next cycle)
