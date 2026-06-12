interface Props {
  score: number
}

export function RiskGauge({ score }: Props) {
  const pct = Math.min(score * 100, 100)
  const color =
    pct >= 85 ? 'var(--critical)' : pct >= 70 ? 'var(--danger)' : pct >= 50 ? 'var(--warning)' : 'var(--success)'

  return (
    <div className="panel p-4 flex flex-col items-center justify-center">
      <h3 className="text-xs font-semibold uppercase mb-3" style={{ color: 'var(--text-secondary)' }}>
        Current Risk Score
      </h3>
      <div className="relative w-32 h-32">
        <svg viewBox="0 0 100 100" className="w-full h-full -rotate-90">
          <circle cx="50" cy="50" r="42" fill="none" stroke="var(--border)" strokeWidth="8" />
          <circle
            cx="50"
            cy="50"
            r="42"
            fill="none"
            stroke={color}
            strokeWidth="8"
            strokeDasharray={`${pct * 2.64} 264`}
            strokeLinecap="round"
          />
        </svg>
        <div className="absolute inset-0 flex items-center justify-center">
          <span className="text-2xl font-bold" style={{ color }}>
            {pct.toFixed(0)}%
          </span>
        </div>
      </div>
    </div>
  )
}
