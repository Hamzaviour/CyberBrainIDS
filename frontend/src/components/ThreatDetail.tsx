import { useEffect, useRef, useState } from 'react'
import { askThreatQuestion, getReportUrl, type ThreatChatMessage } from '../api/client'
import type { Alert } from '../api/client'

interface Props {
  alert: Alert | null
  llmContent?: string
}

function renderMarkdown(text: string) {
  return text.split('\n').map((line, i) => {
    if (line.startsWith('### ')) {
      return (
        <h4 key={i} className="font-semibold mt-3 mb-1" style={{ color: 'var(--accent)' }}>
          {line.replace('### ', '')}
        </h4>
      )
    }
    if (line.startsWith('## ')) {
      return (
        <h3 key={i} className="font-bold mt-4 mb-2" style={{ color: 'var(--text-primary)' }}>
          {line.replace('## ', '')}
        </h3>
      )
    }
    if (line.startsWith('- ')) {
      return (
        <li key={i} className="ml-4 text-sm" style={{ color: 'var(--text-secondary)' }}>
          {line.replace('- ', '')}
        </li>
      )
    }
    if (line.trim()) {
      return (
        <p key={i} className="text-sm my-1" style={{ color: 'var(--text-secondary)' }}>
          {line}
        </p>
      )
    }
    return null
  })
}

export function ThreatDetail({ alert, llmContent }: Props) {
  const [question, setQuestion] = useState('')
  const [chat, setChat] = useState<ThreatChatMessage[]>([])
  const [asking, setAsking] = useState(false)
  const [askError, setAskError] = useState('')
  const scrollRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    setChat([])
    setQuestion('')
    setAskError('')
  }, [alert?.id])

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight
    }
  }, [chat, asking, llmContent, alert?.id])

  const handleAsk = async () => {
    if (!alert || !question.trim() || asking) return

    const userQuestion = question.trim()
    setQuestion('')
    setAskError('')
    setAsking(true)
    setChat((prev) => [...prev, { role: 'user', content: userQuestion }])

    try {
      const { answer } = await askThreatQuestion(alert.id, userQuestion, chat)
      setChat((prev) => [...prev, { role: 'assistant', content: answer }])
    } catch (e) {
      const message = e instanceof Error ? e.message : 'Failed to get answer'
      setAskError(message)
      setChat((prev) => prev.slice(0, -1))
      setQuestion(userQuestion)
    } finally {
      setAsking(false)
    }
  }

  if (!alert) {
    return (
      <div className="panel p-6 h-full flex items-center justify-center">
        <p style={{ color: 'var(--text-secondary)' }}>Select an alert to view threat analysis</p>
      </div>
    )
  }

  const report = llmContent || alert.llm_report?.content

  return (
    <div className="panel p-4 h-full flex flex-col overflow-hidden min-h-0">
      <div className="flex justify-between items-start mb-4 shrink-0">
        <div>
          <h2 className="text-lg font-bold" style={{ color: 'var(--text-primary)' }}>
            Threat Analysis
          </h2>
          <p className="text-sm font-mono mt-1" style={{ color: 'var(--text-secondary)' }}>
            {alert.src_ip} → {alert.dst_ip}:{alert.dst_port}
          </p>
        </div>
        <div className="flex gap-2 items-center">
          <span className={`text-sm font-bold uppercase severity-${alert.severity}`}>
            {alert.severity}
          </span>
          <a
            href={getReportUrl(alert.id)}
            target="_blank"
            rel="noreferrer"
            className="px-3 py-1 rounded text-xs font-medium"
            style={{ background: 'var(--accent)', color: '#fff' }}
          >
            Export PDF
          </a>
        </div>
      </div>

      <div className="grid grid-cols-3 gap-3 mb-4 shrink-0">
        {[
          ['Ensemble Score', `${(alert.score * 100).toFixed(1)}%`],
          ['Packet Rate', `${Number(alert.features.packet_rate || 0).toFixed(1)} pps`],
          ['SYN Ratio', `${Number(alert.features.syn_ratio || 0).toFixed(2)}`],
        ].map(([label, value]) => (
          <div key={label} className="p-2 rounded" style={{ background: 'var(--bg-primary)' }}>
            <p className="text-xs" style={{ color: 'var(--text-secondary)' }}>{label}</p>
            <p className="text-sm font-bold" style={{ color: 'var(--text-primary)' }}>{value}</p>
          </div>
        ))}
      </div>

      {alert.features.model_scores && typeof alert.features.model_scores === 'object' && (
        <div className="flex gap-3 mb-4 shrink-0">
          {Object.entries(alert.features.model_scores as Record<string, number>).map(([model, score]) => (
            <div key={model} className="flex-1 p-2 rounded text-center" style={{ background: 'var(--bg-primary)' }}>
              <p className="text-xs capitalize" style={{ color: 'var(--text-secondary)' }}>
                {model.replace('_', ' ')}
              </p>
              <p className="text-sm font-bold" style={{ color: 'var(--accent)' }}>
                {(score * 100).toFixed(1)}%
              </p>
            </div>
          ))}
        </div>
      )}

      <div ref={scrollRef} className="flex-1 overflow-y-auto min-h-0 pr-1">
        {report ? (
          <div className="mb-4">{renderMarkdown(report)}</div>
        ) : (
          <div className="flex items-center gap-2 mb-4" style={{ color: 'var(--text-secondary)' }}>
            <div className="animate-pulse w-2 h-2 rounded-full" style={{ background: 'var(--accent)' }} />
            Generating LLM threat explanation...
          </div>
        )}

        {chat.length > 0 && (
          <div
            className="mt-4 pt-4 space-y-3"
            style={{ borderTop: '1px solid var(--border)' }}
          >
            <p className="text-xs font-semibold uppercase tracking-wider" style={{ color: 'var(--text-secondary)' }}>
              Follow-up Q&amp;A (RAG + LLM)
            </p>
            {chat.map((msg, i) => (
              <div
                key={i}
                className="p-3 rounded-lg"
                style={{
                  background: msg.role === 'user' ? 'var(--bg-primary)' : 'transparent',
                  border: `1px solid ${msg.role === 'user' ? 'var(--border)' : 'var(--accent)'}`,
                }}
              >
                <p
                  className="text-xs font-semibold mb-1 uppercase"
                  style={{ color: msg.role === 'user' ? 'var(--text-secondary)' : 'var(--accent)' }}
                >
                  {msg.role === 'user' ? 'You' : 'CyberBrain'}
                </p>
                <div>{renderMarkdown(msg.content)}</div>
              </div>
            ))}
          </div>
        )}

        {asking && (
          <div className="flex items-center gap-2 mt-3" style={{ color: 'var(--text-secondary)' }}>
            <div className="animate-pulse w-2 h-2 rounded-full" style={{ background: 'var(--accent)' }} />
            Searching knowledge base and generating answer...
          </div>
        )}
      </div>

      <div className="mt-3 pt-3 shrink-0" style={{ borderTop: '1px solid var(--border)' }}>
        <label
          htmlFor="threat-question"
          className="text-xs font-semibold uppercase tracking-wider block mb-2"
          style={{ color: 'var(--text-secondary)' }}
        >
          Ask about this threat
        </label>
        <div className="flex gap-2">
          <input
            id="threat-question"
            type="text"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault()
                handleAsk()
              }
            }}
            placeholder="e.g. What MITRE technique applies? How do I mitigate this?"
            disabled={asking}
            className="flex-1 px-3 py-2 rounded text-sm"
            style={{
              background: 'var(--bg-primary)',
              color: 'var(--text-primary)',
              border: '1px solid var(--border)',
            }}
          />
          <button
            type="button"
            onClick={handleAsk}
            disabled={asking || !question.trim()}
            className="px-4 py-2 rounded text-sm font-medium cursor-pointer disabled:opacity-50"
            style={{ background: 'var(--accent)', color: '#fff' }}
          >
            Ask
          </button>
        </div>
        {askError && (
          <p className="text-xs mt-2" style={{ color: 'var(--danger, #ef4444)' }}>
            {askError}
          </p>
        )}
        <p className="text-xs mt-2" style={{ color: 'var(--text-secondary)' }}>
          Answers use MITRE/CVE knowledge from RAG and OpenRouter LLM for this alert.
        </p>
      </div>
    </div>
  )
}
