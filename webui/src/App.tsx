import { useStore, normalizeAssessment } from './store';
import ScoreGauge from './components/ScoreGauge';
import RiskBadge from './components/RiskBadge';
import DimensionBars from './components/DimensionBars';
import ComplianceCards from './components/ComplianceCards';
import FindingsTable from './components/FindingsTable';
import CBOMTable from './components/CBOMTable';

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
                  const assessment = normalizeAssessment(data);
                  useStore.getState().setAssessment(assessment);
                } catch (err) {
                  alert('Failed to parse or load JSON: ' + err);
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
