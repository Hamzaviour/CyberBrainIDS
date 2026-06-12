interface Props {
  listening: boolean
  supported: boolean
  feedback: string
  lastTranscript: string
  onToggle: () => void
}

const COMMANDS = [
  '"Start capture"',
  '"Start replay"',
  '"Pause replay"',
  '"Stop capture"',
  '"Explain last alert"',
  '"Show critical alerts"',
  '"Show high severity"',
  '"Toggle theme"',
  '"Show status"',
]

export function VoiceAssistant({ listening, supported, feedback, lastTranscript, onToggle }: Props) {
  if (!supported) {
    return (
      <div className="panel p-3 text-xs" style={{ color: 'var(--text-secondary)' }}>
        Voice commands require Chrome or Edge (Web Speech API).
      </div>
    )
  }

  return (
    <div className="panel p-4">
      <div className="flex items-center justify-between mb-3">
        <h3 className="text-xs font-semibold uppercase tracking-wider" style={{ color: 'var(--text-secondary)' }}>
          Voice Assistant
        </h3>
        <button
          onClick={onToggle}
          className="flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium cursor-pointer transition-all"
          style={{
            background: listening ? 'var(--danger)' : 'var(--accent)',
            color: '#fff',
            boxShadow: listening ? '0 0 12px var(--danger)' : 'none',
          }}
        >
          <span className={`w-2 h-2 rounded-full bg-white ${listening ? 'animate-pulse' : ''}`} />
          {listening ? 'Listening...' : 'Speak'}
        </button>
      </div>

      {feedback && (
        <p className="text-sm mb-2" style={{ color: 'var(--accent)' }}>
          {feedback}
        </p>
      )}
      {lastTranscript && (
        <p className="text-xs mb-3 italic" style={{ color: 'var(--text-secondary)' }}>
          Heard: &quot;{lastTranscript}&quot;
        </p>
      )}

      <div className="space-y-1">
        <p className="text-xs font-medium mb-1" style={{ color: 'var(--text-primary)' }}>
          Try saying:
        </p>
        {COMMANDS.map((cmd) => (
          <p key={cmd} className="text-xs" style={{ color: 'var(--text-secondary)' }}>
            {cmd}
          </p>
        ))}
      </div>
    </div>
  )
}
