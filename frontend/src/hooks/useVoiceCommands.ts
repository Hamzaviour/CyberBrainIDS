import { useCallback, useEffect, useRef, useState } from 'react'

export type VoiceAction =
  | 'start_capture'
  | 'stop_capture'
  | 'start_replay'
  | 'pause_replay'
  | 'explain_last'
  | 'show_critical'
  | 'show_high'
  | 'show_all'
  | 'toggle_theme'
  | 'show_status'
  | 'select_latest'

interface VoiceCommandHandlers {
  onStartCapture: () => void
  onStopCapture: () => void
  onStartReplay?: () => void
  onPauseReplay?: () => void
  onExplainLast: () => void
  onShowCritical: () => void
  onShowHigh: () => void
  onShowAll: () => void
  onToggleTheme: () => void
  onShowStatus: () => void
  onSelectLatest: () => void
}

const COMMAND_MAP: { patterns: RegExp[]; action: VoiceAction }[] = [
  { patterns: [/start\s*(capture|monitoring|sniff)/i, /begin\s*monitor/i], action: 'start_capture' },
  { patterns: [/stop\s*(capture|monitoring|sniff|replay)/i, /end\s*monitor/i], action: 'stop_capture' },
  { patterns: [/start\s*replay/i, /replay\s*pcap/i, /begin\s*replay/i], action: 'start_replay' },
  { patterns: [/pause\s*replay/i, /pause\s*forensic/i], action: 'pause_replay' },
  { patterns: [/explain\s*(last|latest|recent)\s*alert/i, /what\s*(is|was)\s*(the\s*)?(last|latest)\s*threat/i], action: 'explain_last' },
  { patterns: [/show\s*critical/i, /critical\s*alerts/i], action: 'show_critical' },
  { patterns: [/show\s*high(\s*severity)?/i, /high\s*severity/i], action: 'show_high' },
  { patterns: [/show\s*all\s*alerts/i, /clear\s*filter/i], action: 'show_all' },
  { patterns: [/toggle\s*theme/i, /dark\s*mode/i, /light\s*mode/i, /switch\s*theme/i], action: 'toggle_theme' },
  { patterns: [/show\s*status/i, /system\s*status/i, /what.*status/i], action: 'show_status' },
  { patterns: [/select\s*(latest|last|newest)/i, /open\s*latest/i], action: 'select_latest' },
]

function parseCommand(transcript: string): VoiceAction | null {
  const text = transcript.toLowerCase().trim()
  for (const { patterns, action } of COMMAND_MAP) {
    if (patterns.some((p) => p.test(text))) return action
  }
  return null
}

export function useVoiceCommands(handlers: VoiceCommandHandlers) {
  const [listening, setListening] = useState(false)
  const [supported, setSupported] = useState(false)
  const [lastTranscript, setLastTranscript] = useState('')
  const [lastAction, setLastAction] = useState<string | null>(null)
  const [feedback, setFeedback] = useState('')
  const recognitionRef = useRef<SpeechRecognition | null>(null)
  const handlersRef = useRef(handlers)
  handlersRef.current = handlers

  useEffect(() => {
    const SR = window.SpeechRecognition || window.webkitSpeechRecognition
    setSupported(!!SR)
    if (!SR) return

    const recognition = new SR()
    recognition.continuous = false
    recognition.interimResults = false
    recognition.lang = 'en-US'
    recognition.maxAlternatives = 1

    recognition.onresult = (event) => {
      const transcript = event.results[0]?.[0]?.transcript ?? ''
      setLastTranscript(transcript)
      const action = parseCommand(transcript)
      if (action) {
        setLastAction(action)
        executeAction(action, handlersRef.current)
        setFeedback(`Executed: ${action.replace(/_/g, ' ')}`)
      } else {
        setFeedback(`Unrecognized: "${transcript}"`)
      }
    }

    recognition.onend = () => setListening(false)
    recognition.onerror = (e) => {
      setListening(false)
      if (e.error !== 'aborted' && e.error !== 'no-speech') {
        setFeedback(`Voice error: ${e.error}`)
      }
    }

    recognitionRef.current = recognition
    return () => recognition.abort()
  }, [])

  const executeAction = (action: VoiceAction, h: VoiceCommandHandlers) => {
    switch (action) {
      case 'start_capture': h.onStartCapture(); break
      case 'stop_capture': h.onStopCapture(); break
      case 'start_replay': h.onStartReplay?.(); break
      case 'pause_replay': h.onPauseReplay?.(); break
      case 'explain_last': h.onExplainLast(); break
      case 'show_critical': h.onShowCritical(); break
      case 'show_high': h.onShowHigh(); break
      case 'show_all': h.onShowAll(); break
      case 'toggle_theme': h.onToggleTheme(); break
      case 'show_status': h.onShowStatus(); break
      case 'select_latest': h.onSelectLatest(); break
    }
  }

  const toggleListening = useCallback(() => {
    const recognition = recognitionRef.current
    if (!recognition) return

    if (listening) {
      recognition.stop()
      setListening(false)
    } else {
      setFeedback('Listening...')
      setLastAction(null)
      recognition.start()
      setListening(true)
    }
  }, [listening])

  return {
    listening,
    supported,
    lastTranscript,
    lastAction,
    feedback,
    toggleListening,
  }
}
