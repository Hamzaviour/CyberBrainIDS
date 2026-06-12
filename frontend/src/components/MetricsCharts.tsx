import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { MetricsPoint } from '../api/client'
import { useTheme } from '../theme/ThemeProvider'

interface Props {
  metrics: MetricsPoint[]
}

export function MetricsCharts({ metrics }: Props) {
  const { theme } = useTheme()
  const gridColor = theme === 'dark' ? '#2d3a52' : '#cbd5e1'
  const textColor = theme === 'dark' ? '#94a3b8' : '#64748b'
  const accent = theme === 'dark' ? '#06b6d4' : '#0891b2'

  const latest = metrics[metrics.length - 1]
  const chartData = metrics.map((m, i) => ({
    name: `${i}`,
    rate: m.packet_rate,
    risk: m.risk_score * 100,
    bandwidth: m.bandwidth_bps / 1000,
  }))

  const protoData = latest
    ? [
        { name: 'TCP', value: latest.tcp_count, color: accent },
        { name: 'UDP', value: latest.udp_count, color: '#8b5cf6' },
        { name: 'ICMP', value: latest.icmp_count, color: '#f59e0b' },
        { name: 'Other', value: latest.other_count, color: '#64748b' },
      ].filter((d) => d.value > 0)
    : []

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
      <div className="panel p-4 lg:col-span-2">
        <h3 className="text-xs font-semibold uppercase mb-2" style={{ color: 'var(--text-secondary)' }}>
          Packet Rate & Risk Score
        </h3>
        <ResponsiveContainer width="100%" height={180}>
          <AreaChart data={chartData}>
            <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
            <XAxis dataKey="name" tick={{ fill: textColor, fontSize: 10 }} />
            <YAxis tick={{ fill: textColor, fontSize: 10 }} />
            <Tooltip
              contentStyle={{
                background: 'var(--bg-panel)',
                border: '1px solid var(--border)',
                color: 'var(--text-primary)',
              }}
            />
            <Area type="monotone" dataKey="rate" stroke={accent} fill={accent} fillOpacity={0.2} name="pps" />
            <Area type="monotone" dataKey="risk" stroke="#ef4444" fill="#ef4444" fillOpacity={0.1} name="risk %" />
          </AreaChart>
        </ResponsiveContainer>
      </div>

      <div className="panel p-4">
        <h3 className="text-xs font-semibold uppercase mb-2" style={{ color: 'var(--text-secondary)' }}>
          Protocol Distribution
        </h3>
        {protoData.length > 0 ? (
          <ResponsiveContainer width="100%" height={180}>
            <PieChart>
              <Pie data={protoData} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={60} label>
                {protoData.map((entry, i) => (
                  <Cell key={i} fill={entry.color} />
                ))}
              </Pie>
              <Tooltip />
            </PieChart>
          </ResponsiveContainer>
        ) : (
          <p className="text-sm text-center py-12" style={{ color: 'var(--text-secondary)' }}>
            Waiting for traffic...
          </p>
        )}
      </div>

      <div className="panel p-4 lg:col-span-3">
        <h3 className="text-xs font-semibold uppercase mb-2" style={{ color: 'var(--text-secondary)' }}>
          Bandwidth (Kbps)
        </h3>
        <ResponsiveContainer width="100%" height={120}>
          <BarChart data={chartData}>
            <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
            <XAxis dataKey="name" tick={{ fill: textColor, fontSize: 10 }} />
            <YAxis tick={{ fill: textColor, fontSize: 10 }} />
            <Tooltip
              contentStyle={{
                background: 'var(--bg-panel)',
                border: '1px solid var(--border)',
                color: 'var(--text-primary)',
              }}
            />
            <Bar dataKey="bandwidth" fill={accent} name="Kbps" />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  )
}
