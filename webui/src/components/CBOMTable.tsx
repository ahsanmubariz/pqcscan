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
                      <span aria-hidden="true">&#x2713;</span> PQC Ready
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-sm font-medium text-critical">
                      <span aria-hidden="true">&#x2717;</span> Classical Only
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
