// webui/src/components/ScoreGauge.tsx
interface ScoreGaugeProps {
  score: number; // 0-100
}

export default function ScoreGauge({ score }: ScoreGaugeProps) {
  const radius = 60;
  const strokeWidth = 8;
  const circumference = 2 * Math.PI * radius;
  const progress = (score / 100) * circumference;

  // Color based on score range — matches riskColor() in pkg/report/report.go
  const getColor = (s: number): string => {
    if (s >= 80) return '#28A745'; // low risk = green
    if (s >= 60) return '#FFC107'; // medium
    if (s >= 40) return '#FD7E14'; // high
    return '#DC3545';               // critical
  };

  const color = getColor(score);

  return (
    <div className="flex flex-col items-center">
      <svg width="160" height="160" viewBox="0 0 160 160" aria-label={`Quantum Readiness Score: ${score} out of 100`}>
        {/* Background circle */}
        <circle
          cx="80" cy="80" r={radius}
          fill="none"
          stroke="#E5E7EB"
          strokeWidth={strokeWidth}
        />
        {/* Progress arc — starts from top (rotate -90deg) */}
        <circle
          cx="80" cy="80" r={radius}
          fill="none"
          stroke={color}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={`${progress} ${circumference}`}
          transform="rotate(-90 80 80)"
        />
        {/* Score text */}
        <text x="80" y="74" textAnchor="middle" className="text-3xl font-bold fill-gray-900">
          {score}
        </text>
        <text x="80" y="96" textAnchor="middle" className="text-sm fill-gray-500">
          / 100
        </text>
      </svg>
      <span className="mt-2 text-sm font-medium text-gray-600">Quantum Readiness</span>
    </div>
  );
}
