const API_BASE = '/api'

export interface Alert {
  id: string
  timestamp: string
  src_ip: string
  dst_ip: string
  dst_port: number
  features: Record<string, number | string>
  score: number
  severity: string
  is_anomaly: boolean
  llm_report?: {
    content: string
    rag_context: string
    created_at: string
  }
}

export interface MetricsPoint {
  timestamp: string
  packet_rate: number
  bandwidth_bps: number
  syn_ratio: number
  risk_score: number
  tcp_count: number
  udp_count: number
  icmp_count: number
  other_count: number
}

export interface ModelInfo {
  ensemble?: boolean
  random_forest?: boolean
  xgboost?: boolean
  datasets?: string[]
  nsl_features?: number
  cicids_features?: number
}

export interface ReplayStatus {
  running: boolean
  paused: boolean
  mode: string
  pcap_file: string
  speed: string
  loop: boolean
  preserve_timestamps: boolean
  packets_total: number
  packets_processed: number
  progress_pct: number
  replay_pass: number
  elapsed_seconds: number
}

export interface PcapFile {
  filename: string
  path: string
  size_bytes: number
  source: string
}

export interface HealthStatus {
  status: string
  model_loaded: boolean
  models?: ModelInfo
  capture: {
    running: boolean
    mode: string
    interface: string
    packets_captured: number
    model_loaded: boolean
    replay?: ReplayStatus | null
  }
}

export async function getHealth(): Promise<HealthStatus> {
  const res = await fetch(`${API_BASE}/health`)
  return res.json()
}

export async function getAlerts(limit = 50): Promise<Alert[]> {
  const res = await fetch(`${API_BASE}/alerts?limit=${limit}`)
  const data = await res.json()
  return data.alerts
}

export async function getAlert(id: string): Promise<Alert> {
  const res = await fetch(`${API_BASE}/alerts/${id}`)
  return res.json()
}

export async function getMetrics(limit = 60): Promise<MetricsPoint[]> {
  const res = await fetch(`${API_BASE}/metrics?limit=${limit}`)
  const data = await res.json()
  return data.metrics
}

export async function startCapture(interfaceName?: string): Promise<unknown> {
  const res = await fetch(`${API_BASE}/capture/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ interface: interfaceName || null }),
  })
  return res.json()
}

export async function stopCapture(): Promise<unknown> {
  const res = await fetch(`${API_BASE}/capture/stop`, { method: 'POST' })
  return res.json()
}

export function getReportUrl(alertId: string): string {
  return `${API_BASE}/alerts/${alertId}/report.pdf`
}

export interface ThreatChatMessage {
  role: 'user' | 'assistant'
  content: string
}

export async function askThreatQuestion(
  alertId: string,
  question: string,
  history: ThreatChatMessage[] = [],
): Promise<{ answer: string; rag_sources: number }> {
  const res = await fetch(`${API_BASE}/alerts/${alertId}/ask`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ question, history }),
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(typeof err.detail === 'string' ? err.detail : 'Failed to get answer')
  }
  return res.json()
}

export async function getReplayPcaps(): Promise<{ pcaps: PcapFile[]; speeds: string[] }> {
  const res = await fetch(`${API_BASE}/replay/pcaps`)
  return res.json()
}

export async function startReplay(opts: {
  filename?: string
  pcap_path?: string
  speed?: string
  loop?: boolean
  preserve_timestamps?: boolean
}): Promise<unknown> {
  const res = await fetch(`${API_BASE}/replay/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(opts),
  })
  return res.json()
}

export async function pauseReplay(): Promise<unknown> {
  const res = await fetch(`${API_BASE}/replay/pause`, { method: 'POST' })
  return res.json()
}

export async function resumeReplay(): Promise<unknown> {
  const res = await fetch(`${API_BASE}/replay/resume`, { method: 'POST' })
  return res.json()
}

export async function uploadReplayPcap(file: File): Promise<{ filename: string; size_bytes: number }> {
  const form = new FormData()
  form.append('file', file)
  const res = await fetch(`${API_BASE}/replay/upload`, { method: 'POST', body: form })
  if (!res.ok) throw new Error('Upload failed')
  return res.json()
}
