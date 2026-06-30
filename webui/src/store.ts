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
