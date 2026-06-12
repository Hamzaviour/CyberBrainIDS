import { useCallback, useEffect, useRef, useState } from 'react'
import {
  getReplayPcaps,
  pauseReplay,
  resumeReplay,
  startReplay,
  stopCapture,
  uploadReplayPcap,
  type PcapFile,
  type ReplayStatus,
} from '../api/client'

interface Props {
  replayStatus: ReplayStatus | null
  onRefresh: () => void
  onStatusMessage: (msg: string) => void
}

const SPEED_LABELS: Record<string, string> = {
  forensic: 'Forensic (0.25×)',
  slow: 'Slow (0.5×)',
  normal: 'Normal (1×)',
  fast: 'Fast (2×)',
  demo: 'Demo (5×)',
  max: 'Max speed',
}

export function ReplayPanel({ replayStatus, onRefresh, onStatusMessage }: Props) {
  const [pcaps, setPcaps] = useState<PcapFile[]>([])
  const [speeds, setSpeeds] = useState<string[]>([])
  const [selected, setSelected] = useState('sample.pcap')
  const [speed, setSpeed] = useState('demo')
  const [loop, setLoop] = useState(false)
  const [preserveTimestamps, setPreserveTimestamps] = useState(true)
  const [uploading, setUploading] = useState(false)
  const fileInputRef = useRef<HTMLInputElement>(null)

  const loadPcaps = useCallback(async () => {
    try {
      const data = await getReplayPcaps()
      setPcaps(data.pcaps)
      setSpeeds(data.speeds)
      if (data.pcaps.length && !data.pcaps.find((p) => p.filename === selected)) {
        setSelected(data.pcaps[0].filename)
      }
    } catch {
      /* offline */
    }
  }, [selected])

  useEffect(() => {
    loadPcaps()
  }, [loadPcaps])

  const handleStart = async () => {
    await startReplay({ filename: selected, speed, loop, preserve_timestamps: preserveTimestamps })
    onStatusMessage(`Replay started: ${selected} at ${SPEED_LABELS[speed] || speed}`)
    onRefresh()
  }

  const handleStop = async () => {
    await stopCapture()
    onStatusMessage('Replay stopped')
    onRefresh()
  }

  const handlePause = async () => {
    if (replayStatus?.paused) {
      await resumeReplay()
      onStatusMessage('Replay resumed')
    } else {
      await pauseReplay()
      onStatusMessage('Replay paused — forensic step-through')
    }
    onRefresh()
  }

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    setUploading(true)
    try {
      const result = await uploadReplayPcap(file)
      setSelected(result.filename)
      await loadPcaps()
      onStatusMessage(`Uploaded ${result.filename}`)
    } catch {
      onStatusMessage('Upload failed')
    } finally {
      setUploading(false)
      if (fileInputRef.current) fileInputRef.current.value = ''
    }
  }

  const isRunning = replayStatus?.running ?? false
  const progress = replayStatus?.progress_pct ?? 0

  return (
    <div className="panel p-4">
      <h3 className="text-xs font-semibold uppercase mb-3 tracking-wider" style={{ color: 'var(--text-secondary)' }}>
        PCAP Replay Mode
      </h3>
      <p className="text-xs mb-3" style={{ color: 'var(--text-secondary)' }}>
        Demo, testing &amp; forensic analysis — replay captured traffic through the full IDS pipeline.
      </p>

      <div className="space-y-3">
        <div>
          <label className="text-xs block mb-1" style={{ color: 'var(--text-secondary)' }}>PCAP File</label>
          <select
            value={selected}
            onChange={(e) => setSelected(e.target.value)}
            disabled={isRunning}
            className="w-full p-2 rounded text-sm"
            style={{ background: 'var(--bg-primary)', color: 'var(--text-primary)', border: '1px solid var(--border)' }}
          >
            {pcaps.map((p) => (
              <option key={p.filename} value={p.filename}>
                {p.filename} ({(p.size_bytes / 1024).toFixed(1)} KB) — {p.source}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label className="text-xs block mb-1" style={{ color: 'var(--text-secondary)' }}>Playback Speed</label>
          <select
            value={speed}
            onChange={(e) => setSpeed(e.target.value)}
            disabled={isRunning}
            className="w-full p-2 rounded text-sm"
            style={{ background: 'var(--bg-primary)', color: 'var(--text-primary)', border: '1px solid var(--border)' }}
          >
            {(speeds.length ? speeds : Object.keys(SPEED_LABELS)).map((s) => (
              <option key={s} value={s}>{SPEED_LABELS[s] || s}</option>
            ))}
          </select>
        </div>

        <div className="flex gap-4 text-xs" style={{ color: 'var(--text-secondary)' }}>
          <label className="flex items-center gap-1.5 cursor-pointer">
            <input type="checkbox" checked={loop} onChange={(e) => setLoop(e.target.checked)} disabled={isRunning} />
            Loop replay
          </label>
          <label className="flex items-center gap-1.5 cursor-pointer">
            <input
              type="checkbox"
              checked={preserveTimestamps}
              onChange={(e) => setPreserveTimestamps(e.target.checked)}
              disabled={isRunning}
            />
            Forensic timestamps
          </label>
        </div>

        <input ref={fileInputRef} type="file" accept=".pcap,.cap" onChange={handleUpload} className="hidden" />
        <button
          onClick={() => fileInputRef.current?.click()}
          disabled={uploading || isRunning}
          className="w-full py-2 rounded text-xs cursor-pointer panel"
          style={{ color: 'var(--text-primary)' }}
        >
          {uploading ? 'Uploading...' : 'Upload PCAP for Analysis'}
        </button>

        {isRunning && (
          <div>
            <div className="flex justify-between text-xs mb-1" style={{ color: 'var(--text-secondary)' }}>
              <span>{replayStatus?.pcap_file}</span>
              <span>{progress.toFixed(0)}%</span>
            </div>
            <div className="h-2 rounded-full overflow-hidden" style={{ background: 'var(--bg-primary)' }}>
              <div
                className="h-full transition-all duration-300"
                style={{ width: `${progress}%`, background: 'var(--accent)' }}
              />
            </div>
            <p className="text-xs mt-1" style={{ color: 'var(--text-secondary)' }}>
              {replayStatus?.packets_processed}/{replayStatus?.packets_total} pkts
              {replayStatus?.paused ? ' · PAUSED' : ''}
              {replayStatus?.loop ? ' · LOOP' : ''}
            </p>
          </div>
        )}

        <div className="flex gap-2">
          {!isRunning ? (
            <button
              onClick={handleStart}
              className="flex-1 py-2 rounded text-sm font-medium text-white cursor-pointer"
              style={{ background: 'var(--accent)' }}
            >
              Start Replay
            </button>
          ) : (
            <>
              <button
                onClick={handlePause}
                className="flex-1 py-2 rounded text-sm cursor-pointer panel"
                style={{ color: 'var(--text-primary)' }}
              >
                {replayStatus?.paused ? 'Resume' : 'Pause'}
              </button>
              <button
                onClick={handleStop}
                className="flex-1 py-2 rounded text-sm font-medium text-white cursor-pointer"
                style={{ background: 'var(--danger)' }}
              >
                Stop
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  )
}
