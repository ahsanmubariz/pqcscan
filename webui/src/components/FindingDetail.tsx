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
                <span className="text-blue-600 mt-0.5">&#8594;</span>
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
