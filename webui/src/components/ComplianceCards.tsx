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
