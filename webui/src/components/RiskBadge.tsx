// webui/src/components/RiskBadge.tsx
const RISK_COLORS: Record<string, string> = {
  critical: 'bg-critical',
  high: 'bg-high',
  medium: 'bg-medium text-gray-900',
  low: 'bg-low',
};

const RISK_ICONS: Record<string, string> = {
  critical: '\u{1F534}',
  high: '\u{1F7E0}',
  medium: '\u{1F7E1}',
  low: '\u{1F7E2}',
};

interface RiskBadgeProps {
  level: string;
}

export default function RiskBadge({ level }: RiskBadgeProps) {
  const colorClass = RISK_COLORS[level] ?? 'bg-info';
  const icon = RISK_ICONS[level] ?? '';
  const label = level.charAt(0).toUpperCase() + level.slice(1);

  return (
    <span className={`inline-flex items-center gap-1 px-3 py-1 rounded-md text-sm font-semibold text-white ${colorClass}`} title={label}>
      <span aria-hidden="true">{icon}</span>
      {label}
    </span>
  );
}
