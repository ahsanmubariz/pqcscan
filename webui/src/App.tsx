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
