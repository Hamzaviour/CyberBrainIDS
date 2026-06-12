import { useCallback, useEffect, useRef, useState } from 'react'
import type { Alert, MetricsPoint } from '../api/client'

interface WSMessage {
  type: 'alert' | 'metrics' | 'llm_report' | 'status'
  data: unknown
}

export function useWebSocket() {
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [metrics, setMetrics] = useState<MetricsPoint[]>([])
  const [connected, setConnected] = useState(false)
  const [llmReports, setLlmReports] = useState<Record<string, string>>({})
  const wsRef = useRef<WebSocket | null>(null)
  const retryRef = useRef(0)

  const connect = useCallback(() => {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const ws = new WebSocket(`${protocol}//${window.location.host}/ws/alerts`)
    wsRef.current = ws

    ws.onopen = () => {
      setConnected(true)
      retryRef.current = 0
    }

    ws.onmessage = (event) => {
      const msg: WSMessage = JSON.parse(event.data)
      if (msg.type === 'alert') {
        setAlerts((prev) => [msg.data as Alert, ...prev].slice(0, 100))
      } else if (msg.type === 'metrics') {
        setMetrics((prev) => [...prev, msg.data as MetricsPoint].slice(-60))
      } else if (msg.type === 'llm_report') {
        const report = msg.data as { alert_id: string; content: string }
        setLlmReports((prev) => ({ ...prev, [report.alert_id]: report.content }))
      }
    }

    ws.onclose = () => {
      setConnected(false)
      const delay = Math.min(1000 * 2 ** retryRef.current, 30000)
      retryRef.current += 1
      setTimeout(connect, delay)
    }

    ws.onerror = () => ws.close()
  }, [])

  useEffect(() => {
    connect()
    return () => wsRef.current?.close()
  }, [connect])

  return { alerts, metrics, connected, llmReports, setAlerts }
}
