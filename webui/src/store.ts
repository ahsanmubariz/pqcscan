import { create } from 'zustand';
import type { Assessment, Finding, ModuleName, Severity } from './types';

// ── ScanResult type (from pqcscan scan --output) ────────────────
interface ScanResult {
  target: string;
  started: string;
  finished: string;
  findings?: Finding[];
  modules_run: ModuleName[];
}

function isScanResult(data: unknown): data is ScanResult {
  const obj = data as Record<string, unknown>;
  return (
    typeof obj === 'object' &&
    obj !== null &&
    typeof obj.target === 'string' &&
    Array.isArray(obj.modules_run) &&
    !('score' in obj) // Assessment has a score field; ScanResult does not
  );
}

// ── Client-side assessment (mirrors pkg/assess/assess.go) ────────
function assessScan(result: ScanResult): Assessment {
  const findings = result.findings ?? [];

  // Count by severity
  const counts = countBySeverity(findings);

  // Compute score (0-100, same formula as Go code)
  const score = computeScore(counts);

  // Compute risk level
  const overallRisk = computeOverallRisk(counts);

  // QRAMM dimensions
  const governance = dimensionGovernance(result);
  const tooling = dimensionTooling(result);
  const people: Assessment['dimensions']['people'] = {
    name: 'People',
    score: 0,
    max_score: 25,
    description: 'Requires manual assessment. Measures team readiness and PQC expertise.',
  };
  const roadmap = dimensionRoadmap(result);

  // Compliance (simplified — checks for high/critical findings)
  const compliance = computeCompliance(findings);

  // Collect recommendations
  const recSet = new Map<string, { title: string; description: string; action: string }>();
  for (const f of findings) {
    for (const r of f.recommendations ?? []) {
      if (!recSet.has(r.title)) {
        recSet.set(r.title, r);
      }
    }
  }
  const recommendations = Array.from(recSet.values());

  return {
    result: {
      target: result.target,
      started: result.started,
      finished: result.finished,
      modules_run: result.modules_run,
    },
    overall_risk: overallRisk,
    score,
    dimensions: { governance, tooling, people, roadmap },
    compliance,
    recommendations,
    findings,
    generated_at: new Date().toISOString(),
  };
}

// ── Scoring (mirrors pkg/assess/assess.go) ───────────────────────
interface SeverityCount {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  unknown: number;
}

function countBySeverity(findings: Finding[]): SeverityCount {
  const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };
  for (const f of findings) {
    if (f.quantum_risk.level === 'unknown') {
      c.unknown++;
      continue;
    }
    switch (f.severity) {
      case 'critical': c.critical++; break;
      case 'high': c.high++; break;
      case 'medium': c.medium++; break;
      case 'low': c.low++; break;
      case 'info': c.info++; break;
    }
  }
  return c;
}

function computeScore(c: SeverityCount): number {
  const total = c.critical + c.high + c.medium + c.low + c.info + c.unknown;
  if (total === 0) return 100;

  const penalty = c.critical * 10 + c.high * 5 + c.medium * 2 + c.low * 1 + c.info * 0 + c.unknown * 0.5;
  const maxPenalty = total * 10;
  let ratio = 1 - penalty / maxPenalty;
  if (ratio < 0) ratio = 0;
  return Math.min(100, Math.max(0, Math.round(ratio * 100)));
}

function computeOverallRisk(c: SeverityCount): string {
  if (c.critical > 0 || c.high > 5) return 'critical';
  if (c.high > 0 || c.medium > 10) return 'high';
  if (c.medium > 0) return 'medium';
  return 'low';
}

function dimensionGovernance(result: ScanResult): { name: string; score: number; max_score: number; description: string } {
  let score = 25;
  for (const f of result.findings ?? []) {
    if ((f.severity === 'critical' || f.severity === 'high') && isPolicyRelated(f)) {
      score -= 5;
    } else if (f.severity === 'medium' && isPolicyRelated(f)) {
      score -= 2;
    }
  }
  return { name: 'Governance', score: Math.max(0, score), max_score: 25, description: 'Measures policy compliance and governance maturity for PQC migration.' };
}

function dimensionTooling(result: ScanResult): { name: string; score: number; max_score: number; description: string } {
  const findings = result.findings ?? [];
  if (findings.length === 0) return { name: 'Tooling', score: 25, max_score: 25, description: 'Measures PQC tooling coverage. No findings implies full PQC coverage.' };

  let classicalCount = 0;
  for (const f of findings) {
    if (f.quantum_risk.level === 'critical' || f.quantum_risk.level === 'high') classicalCount++;
  }
  const pqcRatio = 1 - classicalCount / findings.length;
  return { name: 'Tooling', score: Math.max(0, Math.round(pqcRatio * 25)), max_score: 25, description: 'Measures PQC tooling coverage based on cryptographic asset analysis.' };
}

function dimensionRoadmap(result: ScanResult): { name: string; score: number; max_score: number; description: string } {
  let score = 25;
  for (const f of result.findings ?? []) {
    if (f.quantum_risk.level === 'critical' || f.quantum_risk.level === 'high') score -= 2;
  }
  return { name: 'Roadmap', score: Math.max(0, score), max_score: 25, description: 'Measures migration roadmap maturity based on remaining classical-only assets.' };
}

function isPolicyRelated(f: Finding): boolean {
  if (f.asset.type === 'config') return true;
  if (f.quantum_risk.standard_ref) return true;
  return false;
}

const STANDARDS = ['NIST SP 800-208', 'FIPS 203', 'FIPS 204', 'FIPS 205', 'CNSA 2.0'];

function computeCompliance(findings: Finding[]): Record<string, { standard: string; compliant: boolean; gaps?: string[] }> {
  const out: Record<string, { standard: string; compliant: boolean; gaps?: string[] }> = {};
  for (const std of STANDARDS) {
    const status: { standard: string; compliant: boolean; gaps?: string[] } = { standard: std, compliant: true };
    for (const f of findings) {
      if (!isRelevantToStandard(f, std)) continue;
      if (f.severity === 'critical' || f.severity === 'high') {
        status.compliant = false;
        const gap = f.quantum_risk.algorithm ? `${f.quantum_risk.algorithm}: ${f.title}` : f.title;
        status.gaps ??= [];
        status.gaps.push(gap);
      }
    }
    out[std] = status;
  }
  return out;
}

function isRelevantToStandard(f: Finding, std: string): boolean {
  if (f.quantum_risk.standard_ref === std) return true;
  const algo = f.quantum_risk.algorithm.toUpperCase();
  switch (std) {
    case 'NIST SP 800-208':
      return f.asset.type === 'host' || f.asset.type === 'certificate' || algo.includes('RSA') || algo.includes('ECDH') || algo.includes('ECDSA');
    case 'FIPS 203':
      return algo.includes('RSA') || algo.includes('ECDH') || algo.includes('DH') || algo.includes('KEM');
    case 'FIPS 204':
      return algo.includes('RSA') || algo.includes('ECDSA') || algo.includes('DSA') || algo.includes('SIGNATURE');
    case 'FIPS 205':
      return algo.includes('RSA') || algo.includes('ECDSA');
    case 'CNSA 2.0':
      return f.severity === 'critical' || f.severity === 'high';
  }
  return false;
}

// ── Normalize any JSON into Assessment shape ─────────────────────
function normalizeAssessment(data: unknown): Assessment {
  if (isScanResult(data)) {
    return assessScan(data as ScanResult);
  }
  // Assume it's already an Assessment
  return data as Assessment;
}

// ── Zustand store ────────────────────────────────────────────────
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

// Export for use in App.tsx loader
export { normalizeAssessment };
