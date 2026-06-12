import { useTheme } from '../theme/ThemeProvider'
import type { HealthStatus } from '../api/client'

interface Props {
  health: HealthStatus | null
  onStartCapture: () => void
  onStopCapture: () => void
  voiceListening?: boolean
  onVoiceToggle?: () => void
  voiceSupported?: boolean
}

export function Header({
  health,
  onStartCapture,
  onStopCapture,
  voiceListening,
  onVoiceToggle,
  voiceSupported,
}: Props) {
  const { theme, toggleTheme } = useTheme()
  const capture = health?.capture

  return (
    <header
      className="flex items-center justify-between px-6 py-4 border-b"
      style={{ borderColor: 'var(--border)', background: 'var(--bg-secondary)' }}
    >
      <div className="flex items-center gap-3">
        <div
          className="w-10 h-10 rounded-lg flex items-center justify-center font-bold text-lg"
          style={{ background: 'var(--accent)', color: '#fff' }}
        >
          CB
        </div>
        <div>
          <h1 className="text-xl font-bold" style={{ color: 'var(--text-primary)' }}>
            CyberBrain IDS
          </h1>
          <p className="text-xs" style={{ color: 'var(--text-secondary)' }}>
            Smart Threat Detection · SOC Command Center
          </p>
        </div>
      </div>

      <div className="flex items-center gap-4">
        <div className="flex items-center gap-2 text-sm" style={{ color: 'var(--text-secondary)' }}>
          <span
            className="w-2 h-2 rounded-full"
            style={{ background: capture?.running ? 'var(--success)' : 'var(--text-secondary)' }}
          />
          {capture?.running
            ? capture.mode === 'replay'
              ? `Replay: ${capture.replay?.pcap_file || 'PCAP'} ${capture.replay?.progress_pct?.toFixed(0) ?? 0}%`
              : `Capturing (${capture.mode})`
            : 'Idle'}
          {capture?.packets_captured ? ` · ${capture.packets_captured} pkts` : ''}
        </div>

        <div className="flex items-center gap-2 text-sm" style={{ color: 'var(--text-secondary)' }}>
          ML: {health?.models?.xgboost ? 'RF+XGB' : health?.model_loaded ? 'RF' : '✗'}
        </div>

        {voiceSupported && onVoiceToggle && (
          <button
            onClick={onVoiceToggle}
            className="px-3 py-2 rounded-lg text-sm cursor-pointer panel flex items-center gap-1.5"
            style={{
              color: voiceListening ? 'var(--danger)' : 'var(--text-primary)',
              borderColor: voiceListening ? 'var(--danger)' : 'var(--border)',
            }}
            title="Voice commands"
          >
            <span className={voiceListening ? 'animate-pulse' : ''}>🎤</span>
            {voiceListening ? 'Listening' : 'Voice'}
          </button>
        )}

        {!capture?.running ? (
          <button
            onClick={onStartCapture}
            className="px-4 py-2 rounded-lg text-sm font-medium text-white cursor-pointer"
            style={{ background: 'var(--accent)' }}
          >
            Start Capture
          </button>
        ) : (
          <button
            onClick={onStopCapture}
            className="px-4 py-2 rounded-lg text-sm font-medium cursor-pointer"
            style={{ background: 'var(--danger)', color: '#fff' }}
          >
            Stop Capture
          </button>
        )}

        <button
          onClick={toggleTheme}
          className="px-3 py-2 rounded-lg text-sm cursor-pointer panel"
          style={{ color: 'var(--text-primary)' }}
          title="Toggle theme"
        >
          {theme === 'dark' ? '☀️ Light' : '🌙 Dark'}
        </button>
      </div>
    </header>
  )
}
