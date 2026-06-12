import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  getAlert,
  getAlerts,
  getHealth,
  getMetrics,
  pauseReplay,
  resumeReplay,
  startCapture,
  startReplay,
  stopCapture,
  type Alert,
  type HealthStatus,
  type MetricsPoint,
} from './api/client'
import { AlertFeed } from './components/AlertFeed'
import { AppSidebar, type AppView } from './components/AppSidebar'
import { Header } from './components/Header'
import { MetricsCharts } from './components/MetricsCharts'
import { ModelStatus } from './components/ModelStatus'
import { RiskGauge } from './components/RiskGauge'
import { SeverityFilters } from './components/SeverityFilters'
import { StatusBar } from './components/StatusBar'
import { ThreatDetail } from './components/ThreatDetail'
import { ReplayPanel } from './components/ReplayPanel'
import { VoiceAssistant } from './components/VoiceAssistant'
import { useVoiceCommands } from './hooks/useVoiceCommands'
import { useWebSocket } from './hooks/useWebSocket'
import { ThemeProvider, useTheme } from './theme/ThemeProvider'

function Dashboard() {
  const [health, setHealth] = useState<HealthStatus | null>(null)
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null)
  const [historicalMetrics, setHistoricalMetrics] = useState<MetricsPoint[]>([])
  const [severityFilter, setSeverityFilter] = useState<string | null>(null)
  const [statusMessage, setStatusMessage] = useState('')
  const [activeView, setActiveView] = useState<AppView>('dashboard')
  const { alerts, metrics, connected, llmReports, setAlerts } = useWebSocket()
  const { toggleTheme } = useTheme()

  const refreshHealth = useCallback(async () => {
    try {
      const h = await getHealth()
      setHealth(h)
    } catch {
      /* backend offline */
    }
  }, [])

  useEffect(() => {
    refreshHealth()
    const interval = setInterval(refreshHealth, health?.capture?.mode === 'replay' ? 1000 : 5000)
    return () => clearInterval(interval)
  }, [refreshHealth, health?.capture?.mode])

  useEffect(() => {
    getAlerts().then(setAlerts).catch(() => {})
    getMetrics().then(setHistoricalMetrics).catch(() => {})
  }, [setAlerts])

  const allMetrics = metrics.length > 0 ? metrics : historicalMetrics
  const latestRisk = allMetrics.length > 0 ? allMetrics[allMetrics.length - 1].risk_score : 0

  const handleSelect = useCallback(async (alert: Alert, switchToAnalysis = false) => {
    setSelectedAlert(alert)
    if (switchToAnalysis) {
      setActiveView('analysis')
    }
    try {
      const full = await getAlert(alert.id)
      setSelectedAlert(full)
    } catch {
      /* use cached */
    }
  }, [])

  const handleStart = useCallback(async () => {
    await startCapture()
    refreshHealth()
    setStatusMessage('Capture started')
  }, [refreshHealth])

  const handleStop = useCallback(async () => {
    await stopCapture()
    refreshHealth()
    setStatusMessage('Capture stopped')
  }, [refreshHealth])

  const handleExplainLast = useCallback(() => {
    if (alerts.length > 0) {
      handleSelect(alerts[0], true)
      setStatusMessage('Showing latest alert analysis')
    } else {
      setStatusMessage('No alerts to explain')
    }
  }, [alerts, handleSelect])

  const handleSelectLatest = useCallback(() => {
    if (alerts.length > 0) {
      handleSelect(alerts[0], true)
      setStatusMessage('Selected latest alert')
    }
  }, [alerts, handleSelect])

  const handleShowStatus = useCallback(() => {
    const cap = health?.capture
    const models = health?.models
    const rep = cap?.replay
    setStatusMessage(
      `Mode: ${cap?.running ? cap.mode : 'idle'} | ` +
      `Packets: ${cap?.packets_captured ?? 0}` +
      (rep?.running ? ` | Replay: ${rep.progress_pct}%` : '') +
      ` | ML: RF=${models?.random_forest ? 'on' : 'off'} XGB=${models?.xgboost ? 'on' : 'off'}`
    )
  }, [health])

  const handleStartReplay = useCallback(async () => {
    await startReplay({ filename: 'sample.pcap', speed: 'demo' })
    refreshHealth()
    setActiveView('replay')
    setStatusMessage('Replay started (sample.pcap at demo speed)')
  }, [refreshHealth])

  const handlePauseReplay = useCallback(async () => {
    const paused = health?.capture?.replay?.paused
    if (paused) {
      await resumeReplay()
      setStatusMessage('Replay resumed')
    } else {
      await pauseReplay()
      setStatusMessage('Replay paused')
    }
    refreshHealth()
  }, [health, refreshHealth])

  const voiceHandlers = useMemo(
    () => ({
      onStartCapture: handleStart,
      onStopCapture: handleStop,
      onStartReplay: handleStartReplay,
      onPauseReplay: handlePauseReplay,
      onExplainLast: handleExplainLast,
      onShowCritical: () => { setSeverityFilter('critical'); setActiveView('alerts'); setStatusMessage('Filtering critical alerts') },
      onShowHigh: () => { setSeverityFilter('high'); setActiveView('alerts'); setStatusMessage('Filtering high severity alerts') },
      onShowAll: () => { setSeverityFilter(null); setStatusMessage('Showing all alerts') },
      onToggleTheme: toggleTheme,
      onShowStatus: handleShowStatus,
      onSelectLatest: handleSelectLatest,
    }),
    [handleStart, handleStop, handleStartReplay, handlePauseReplay, handleExplainLast, handleShowStatus, handleSelectLatest, toggleTheme],
  )

  const voice = useVoiceCommands(voiceHandlers)

  const llmContent = selectedAlert
    ? llmReports[selectedAlert.id] || selectedAlert.llm_report?.content
    : undefined

  const alertSidebar = (
    <aside className="w-72 shrink-0 flex flex-col min-h-0 overflow-hidden panel">
      <div className="flex-1 min-h-0 overflow-hidden p-1">
        <AlertFeed
          alerts={alerts}
          selectedId={selectedAlert?.id ?? null}
          onSelect={(a) => handleSelect(a)}
          filterSeverity={severityFilter}
        />
      </div>
    </aside>
  )

  return (
    <div className="h-screen flex flex-col overflow-hidden" style={{ background: 'var(--bg-primary)' }}>
      <Header
        health={health}
        onStartCapture={handleStart}
        onStopCapture={handleStop}
        voiceListening={voice.listening}
        onVoiceToggle={voice.toggleListening}
        voiceSupported={voice.supported}
      />

      {statusMessage && (
        <div
          className="px-6 py-2 text-sm text-center shrink-0"
          style={{ background: 'var(--bg-secondary)', color: 'var(--accent)', borderBottom: '1px solid var(--border)' }}
        >
          {statusMessage}
          <button
            onClick={() => setStatusMessage('')}
            className="ml-3 text-xs opacity-60 cursor-pointer"
          >
            dismiss
          </button>
        </div>
      )}

      <div className="flex flex-1 min-h-0 overflow-hidden">
        <AppSidebar
          active={activeView}
          onChange={setActiveView}
          alertCount={alerts.length}
          selectedAlertId={selectedAlert?.id}
        />

        <main className="flex-1 min-h-0 overflow-hidden flex flex-col p-4">
          {activeView === 'dashboard' && (
            <div className="flex-1 min-h-0 overflow-y-auto space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-bold" style={{ color: 'var(--text-primary)' }}>
                  SOC Dashboard
                </h2>
                <SeverityFilters active={severityFilter} onChange={setSeverityFilter} />
              </div>
              <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
                <div className="xl:col-span-2">
                  <MetricsCharts metrics={allMetrics} />
                </div>
                <div className="space-y-4">
                  <RiskGauge score={latestRisk} />
                  {health?.models && <ModelStatus models={health.models} />}
                  <div className="panel p-4">
                    <p className="text-xs uppercase tracking-wider mb-2" style={{ color: 'var(--text-secondary)' }}>
                      Quick Stats
                    </p>
                    <div className="grid grid-cols-2 gap-3 text-sm">
                      <div>
                        <p style={{ color: 'var(--text-secondary)' }}>Alerts</p>
                        <p className="font-bold text-lg" style={{ color: 'var(--accent)' }}>{alerts.length}</p>
                      </div>
                      <div>
                        <p style={{ color: 'var(--text-secondary)' }}>Packets</p>
                        <p className="font-bold text-lg" style={{ color: 'var(--text-primary)' }}>
                          {health?.capture?.packets_captured ?? 0}
                        </p>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {activeView === 'alerts' && (
            <div className="flex flex-1 min-h-0 gap-4 overflow-hidden">
              {alertSidebar}
              <div className="flex-1 min-h-0 flex flex-col gap-4 overflow-hidden">
                <div className="shrink-0 flex items-center justify-between">
                  <h2 className="text-lg font-bold" style={{ color: 'var(--text-primary)' }}>
                    Live Alert Monitor
                  </h2>
                  <SeverityFilters active={severityFilter} onChange={setSeverityFilter} />
                </div>
                <div className="flex-1 min-h-0 overflow-y-auto panel p-6">
                  {selectedAlert ? (
                    <div>
                      <p className="text-sm mb-4" style={{ color: 'var(--text-secondary)' }}>
                        Selected alert preview — open <strong>Threat Analysis</strong> for full LLM report and Q&amp;A.
                      </p>
                      <div className="grid grid-cols-2 gap-4 max-w-lg">
                        <div>
                          <p className="text-xs" style={{ color: 'var(--text-secondary)' }}>Source → Dest</p>
                          <p className="font-mono text-sm">{selectedAlert.src_ip} → {selectedAlert.dst_ip}:{selectedAlert.dst_port}</p>
                        </div>
                        <div>
                          <p className="text-xs" style={{ color: 'var(--text-secondary)' }}>Severity / Score</p>
                          <p className={`font-bold severity-${selectedAlert.severity}`}>
                            {selectedAlert.severity} · {(selectedAlert.score * 100).toFixed(1)}%
                          </p>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => setActiveView('analysis')}
                        className="mt-6 px-4 py-2 rounded text-sm font-medium cursor-pointer"
                        style={{ background: 'var(--accent)', color: '#fff' }}
                      >
                        Open Threat Analysis →
                      </button>
                    </div>
                  ) : (
                    <div className="h-full flex items-center justify-center">
                      <p style={{ color: 'var(--text-secondary)' }}>
                        Select an alert from the sidebar to preview, or wait for new alerts.
                      </p>
                    </div>
                  )}
                </div>
                <div className="shrink-0">
                  <VoiceAssistant
                    listening={voice.listening}
                    supported={voice.supported}
                    feedback={voice.feedback}
                    lastTranscript={voice.lastTranscript}
                    onToggle={voice.toggleListening}
                  />
                </div>
              </div>
            </div>
          )}

          {activeView === 'analysis' && (
            <div className="flex flex-1 min-h-0 gap-4 overflow-hidden">
              {alertSidebar}
              <div className="flex-1 min-h-0 overflow-hidden">
                <ThreatDetail alert={selectedAlert} llmContent={llmContent} />
              </div>
            </div>
          )}

          {activeView === 'replay' && (
            <div className="flex flex-1 min-h-0 gap-4 overflow-hidden">
              <aside className="w-80 shrink-0 flex flex-col gap-4 min-h-0 overflow-y-auto">
                <ReplayPanel
                  replayStatus={health?.capture?.replay ?? null}
                  onRefresh={refreshHealth}
                  onStatusMessage={setStatusMessage}
                />
                {health?.models && <ModelStatus models={health.models} />}
              </aside>
              <div className="flex-1 min-h-0 overflow-y-auto space-y-4">
                <h2 className="text-lg font-bold" style={{ color: 'var(--text-primary)' }}>
                  Replay Monitor
                </h2>
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
                  <div className="lg:col-span-2">
                    <MetricsCharts metrics={allMetrics} />
                  </div>
                  <RiskGauge score={latestRisk} />
                </div>
                {health?.capture?.replay?.running && (
                  <div className="panel p-4">
                    <p className="text-xs uppercase tracking-wider mb-2" style={{ color: 'var(--text-secondary)' }}>
                      Active Replay
                    </p>
                    <p className="text-sm font-mono" style={{ color: 'var(--text-primary)' }}>
                      {health.capture.replay.pcap_file} · {health.capture.replay.speed} speed ·{' '}
                      {health.capture.replay.progress_pct.toFixed(1)}% complete
                    </p>
                  </div>
                )}
              </div>
            </div>
          )}
        </main>
      </div>

      <StatusBar connected={connected} alertCount={alerts.length} />
    </div>
  )
}

export default function App() {
  return (
    <ThemeProvider>
      <Dashboard />
    </ThemeProvider>
  )
}
