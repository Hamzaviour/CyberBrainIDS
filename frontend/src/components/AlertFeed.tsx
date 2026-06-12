import type { Alert } from '../api/client'

interface Props {
  alerts: Alert[]
  selectedId: string | null
  onSelect: (alert: Alert) => void
  filterSeverity?: string | null
}

function severityClass(severity: string) {
  return `severity-${severity}`
}

export function AlertFeed({ alerts, selectedId, onSelect, filterSeverity }: Props) {
  const filtered = filterSeverity
    ? alerts.filter((a) => a.severity === filterSeverity)
    : alerts

  return (
    <div className="h-full flex flex-col overflow-hidden p-3">
      <div className="flex items-center justify-between mb-3 shrink-0">
        <h2 className="text-sm font-semibold uppercase tracking-wider" style={{ color: 'var(--text-secondary)' }}>
          Live Alert Feed
          {filterSeverity && (
            <span className="ml-2 text-xs normal-case" style={{ color: 'var(--accent)' }}>
              ({filterSeverity} only)
            </span>
          )}
        </h2>
        <span className="text-xs px-2 py-0.5 rounded" style={{ background: 'var(--bg-primary)', color: 'var(--text-secondary)' }}>
          {filtered.length}
        </span>
      </div>
      <div
        className="flex-1 overflow-y-auto overflow-x-hidden space-y-2 pr-1 min-h-0"
        style={{ maxHeight: '100%' }}
      >
        {filtered.length === 0 && (
          <p className="text-sm text-center py-8" style={{ color: 'var(--text-secondary)' }}>
            No alerts yet. Start capture or replay to begin monitoring.
          </p>
        )}
        {filtered.map((alert) => (
          <button
            key={alert.id}
            onClick={() => onSelect(alert)}
            className="w-full text-left p-3 rounded-lg cursor-pointer transition-colors shrink-0"
            style={{
              background: selectedId === alert.id ? 'var(--bg-primary)' : 'transparent',
              border: `1px solid ${selectedId === alert.id ? 'var(--accent)' : 'var(--border)'}`,
            }}
          >
            <div className="flex justify-between items-start">
              <span className={`text-xs font-bold uppercase ${severityClass(alert.severity)}`}>
                {alert.severity}
              </span>
              <span className="text-xs" style={{ color: 'var(--text-secondary)' }}>
                {new Date(alert.timestamp).toLocaleTimeString()}
              </span>
            </div>
            <p className="text-sm mt-1 font-mono truncate" style={{ color: 'var(--text-primary)' }}>
              {alert.src_ip} → {alert.dst_ip}:{alert.dst_port}
            </p>
            <p className="text-xs mt-1" style={{ color: 'var(--text-secondary)' }}>
              Score: {(alert.score * 100).toFixed(1)}%
            </p>
          </button>
        ))}
      </div>
    </div>
  )
}
