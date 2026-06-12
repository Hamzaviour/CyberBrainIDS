interface Props {
  connected: boolean
  alertCount: number
}

export function StatusBar({ connected, alertCount }: Props) {
  return (
    <footer
      className="flex items-center justify-between px-6 py-2 text-xs border-t"
      style={{ borderColor: 'var(--border)', background: 'var(--bg-secondary)', color: 'var(--text-secondary)' }}
    >
      <span>
        WebSocket: {connected ? 'Connected' : 'Reconnecting...'}
      </span>
      <span>Alerts: {alertCount}</span>
      <span>CyberBrain IDS v1.0</span>
    </footer>
  )
}
