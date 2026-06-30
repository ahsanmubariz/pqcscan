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
