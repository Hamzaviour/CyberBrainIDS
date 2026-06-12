export type AppView = 'dashboard' | 'alerts' | 'analysis' | 'replay'

interface NavItem {
  id: AppView
  label: string
  description: string
  icon: string
}

const NAV_ITEMS: NavItem[] = [
  { id: 'dashboard', label: 'Dashboard', description: 'Metrics & risk overview', icon: '◫' },
  { id: 'alerts', label: 'Live Alerts', description: 'Real-time alert feed', icon: '⚡' },
  { id: 'analysis', label: 'Threat Analysis', description: 'LLM reports & Q&A', icon: '◎' },
  { id: 'replay', label: 'PCAP Replay', description: 'Forensic replay mode', icon: '▶' },
]

interface Props {
  active: AppView
  onChange: (view: AppView) => void
  alertCount: number
  selectedAlertId?: string | null
}

export function AppSidebar({ active, onChange, alertCount, selectedAlertId }: Props) {
  return (
    <aside
      className="w-56 shrink-0 flex flex-col border-r overflow-hidden"
      style={{ background: 'var(--bg-secondary)', borderColor: 'var(--border)' }}
    >
      <div className="px-4 py-4 border-b" style={{ borderColor: 'var(--border)' }}>
        <p className="text-xs font-semibold uppercase tracking-wider" style={{ color: 'var(--text-secondary)' }}>
          Navigation
        </p>
      </div>

      <nav className="flex-1 p-2 space-y-1 overflow-y-auto">
        {NAV_ITEMS.map((item) => {
          const isActive = active === item.id
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onChange(item.id)}
              className="w-full text-left px-3 py-3 rounded-lg transition-colors cursor-pointer"
              style={{
                background: isActive ? 'var(--bg-panel)' : 'transparent',
                border: `1px solid ${isActive ? 'var(--accent)' : 'transparent'}`,
                color: 'var(--text-primary)',
              }}
            >
              <div className="flex items-center gap-2">
                <span className="text-lg w-6 text-center" style={{ color: isActive ? 'var(--accent)' : 'var(--text-secondary)' }}>
                  {item.icon}
                </span>
                <span className="text-sm font-medium">{item.label}</span>
                {item.id === 'alerts' && alertCount > 0 && (
                  <span
                    className="ml-auto text-xs px-1.5 py-0.5 rounded-full font-bold"
                    style={{ background: 'var(--accent)', color: '#fff' }}
                  >
                    {alertCount}
                  </span>
                )}
              </div>
              <p className="text-xs mt-1 ml-8" style={{ color: 'var(--text-secondary)' }}>
                {item.description}
              </p>
            </button>
          )
        })}
      </nav>

      {selectedAlertId && (
        <div className="px-4 py-3 border-t text-xs" style={{ borderColor: 'var(--border)', color: 'var(--text-secondary)' }}>
          <span style={{ color: 'var(--accent)' }}>●</span> Alert selected
        </div>
      )}
    </aside>
  )
}
