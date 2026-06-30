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
