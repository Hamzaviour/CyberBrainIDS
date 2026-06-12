interface Props {
  active: string | null
  onChange: (severity: string | null) => void
}

const FILTERS = [
  { id: null, label: 'All' },
  { id: 'critical', label: 'Critical' },
  { id: 'high', label: 'High' },
  { id: 'medium', label: 'Medium' },
  { id: 'low', label: 'Low' },
] as const

export function SeverityFilters({ active, onChange }: Props) {
  return (
    <div className="flex flex-wrap gap-2">
      {FILTERS.map((f) => (
        <button
          key={f.label}
          type="button"
          onClick={() => onChange(f.id)}
          className="px-3 py-1 rounded text-xs font-medium cursor-pointer"
          style={{
            background: active === f.id ? 'var(--accent)' : 'var(--bg-primary)',
            color: active === f.id ? '#fff' : 'var(--text-secondary)',
            border: `1px solid ${active === f.id ? 'var(--accent)' : 'var(--border)'}`,
          }}
        >
          {f.label}
        </button>
      ))}
    </div>
  )
}
