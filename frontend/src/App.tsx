import React, { useState, useEffect, useRef } from 'react';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, Legend
} from 'recharts';
import { useWebSocket } from './hooks/useWebSocket';
import { ThreatAlert, Severity, Stats } from './types';

const API = process.env.REACT_APP_API_URL || 'http://localhost:8000';

// ── Constants ─────────────────────────────────────────────────────────────────
const SEVERITY_COLOR: Record<Severity, string> = {
  LOW:      '#27ae60',
  MEDIUM:   '#f39c12',
  HIGH:     '#e67e22',
  CRITICAL: '#e74c3c',
};

const SEVERITY_BG: Record<Severity, string> = {
  LOW:      'rgba(39,174,96,0.15)',
  MEDIUM:   'rgba(243,156,18,0.15)',
  HIGH:     'rgba(230,126,34,0.15)',
  CRITICAL: 'rgba(231,76,60,0.15)',
};

const THREAT_ICONS: Record<string, string> = {
  PORT_SCAN:       '🔍',
  SSH_BRUTE_FORCE: '🔨',
  DDOS_FLOOD:      '🌊',
  ARP_SPOOFING:    '🎭',
  DNS_TUNNELING:   '🕳️',
  DEAUTH_ATTACK:   '📡',
};

const THREAT_COLORS = [
  '#e74c3c','#e67e22','#f1c40f','#27ae60','#3498db','#9b59b6'
];

// ── Helpers ──────────────────────────────────────────────────────────────────
function timeAgo(ts: string): string {
  const diff = Math.floor((Date.now() - new Date(ts).getTime()) / 1000);
  if (diff < 60)  return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff/60)}m ago`;
  return `${Math.floor(diff/3600)}h ago`;
}

function fmt(n: number): string {
  return n.toLocaleString();
}

// ── Sub-components ────────────────────────────────────────────────────────────

function StatusBar({ connected, alertCount, wsClients }: {
  connected: boolean; alertCount: number; wsClients: number;
}) {
  return (
    <div style={{
      display: 'flex', alignItems: 'center', gap: '24px',
      padding: '8px 24px', background: '#0d1117',
      borderBottom: '1px solid #21262d', fontSize: '12px', color: '#8b949e'
    }}>
      <span style={{ color: connected ? '#27ae60' : '#e74c3c', fontWeight: 700 }}>
        ● {connected ? 'LIVE' : 'RECONNECTING…'}
      </span>
      <span>Session alerts: <strong style={{color:'#c9d1d9'}}>{alertCount}</strong></span>
      <span>WS clients: <strong style={{color:'#c9d1d9'}}>{wsClients}</strong></span>
      <span style={{ marginLeft: 'auto' }}>
        {new Date().toLocaleTimeString()} UTC
      </span>
    </div>
  );
}

function StatCard({ label, value, sub, color }: {
  label: string; value: string | number; sub?: string; color: string;
}) {
  return (
    <div style={{
      background: '#161b22', border: `1px solid ${color}40`,
      borderRadius: '8px', padding: '16px 20px', flex: 1, minWidth: '140px'
    }}>
      <div style={{ fontSize: '11px', color: '#8b949e', textTransform: 'uppercase', letterSpacing: '1px' }}>{label}</div>
      <div style={{ fontSize: '32px', fontWeight: 800, color, marginTop: '4px', fontFamily: 'monospace' }}>{fmt(Number(value))}</div>
      {sub && <div style={{ fontSize: '11px', color: '#8b949e', marginTop: '2px' }}>{sub}</div>}
    </div>
  );
}

function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span style={{
      background: SEVERITY_BG[severity],
      color: SEVERITY_COLOR[severity],
      border: `1px solid ${SEVERITY_COLOR[severity]}60`,
      borderRadius: '4px', padding: '2px 8px',
      fontSize: '10px', fontWeight: 700, letterSpacing: '0.5px'
    }}>
      {severity}
    </span>
  );
}

function AlertRow({ alert, onClick, selected }: {
  alert: ThreatAlert; onClick: () => void; selected: boolean;
}) {
  const rowRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (rowRef.current) {
      rowRef.current.style.animation = 'none';
      void rowRef.current.offsetHeight;
      rowRef.current.style.animation = 'slideIn 0.3s ease';
    }
  }, []);

  return (
    <div
      ref={rowRef}
      onClick={onClick}
      style={{
        display: 'grid',
        gridTemplateColumns: '24px 130px 90px 120px 120px 1fr',
        gap: '12px', alignItems: 'center',
        padding: '10px 16px',
        borderBottom: '1px solid #21262d',
        cursor: 'pointer',
        background: selected ? '#1c2128' : 'transparent',
        borderLeft: selected ? `3px solid ${SEVERITY_COLOR[alert.severity]}` : '3px solid transparent',
        transition: 'background 0.15s',
      }}
      onMouseEnter={e => { if (!selected) (e.currentTarget as HTMLDivElement).style.background = '#161b22'; }}
      onMouseLeave={e => { if (!selected) (e.currentTarget as HTMLDivElement).style.background = 'transparent'; }}
    >
      <span style={{ fontSize: '16px' }}>{THREAT_ICONS[alert.threat_type] || '⚠️'}</span>
      <span style={{ fontFamily: 'monospace', fontSize: '12px', color: '#c9d1d9' }}>
        {alert.src_ip}
      </span>
      <SeverityBadge severity={alert.severity} />
      <span style={{ fontSize: '12px', color: '#58a6ff', fontWeight: 600 }}>
        {alert.threat_type.replace(/_/g, ' ')}
      </span>
      <span style={{ fontSize: '11px', color: '#8b949e' }}>{timeAgo(alert.timestamp)}</span>
      <span style={{ fontSize: '12px', color: '#8b949e', overflow: 'hidden', whiteSpace: 'nowrap', textOverflow: 'ellipsis' }}>
        {alert.description}
      </span>
    </div>
  );
}

function AlertDetail({ alert, onClose }: { alert: ThreatAlert; onClose: () => void }) {
  const ai = alert.ai_explanation;
  return (
    <div style={{
      background: '#161b22', borderLeft: '1px solid #30363d',
      height: '100%', overflowY: 'auto', display: 'flex', flexDirection: 'column'
    }}>
      {/* Header */}
      <div style={{
        padding: '16px', borderBottom: '1px solid #30363d',
        background: SEVERITY_BG[alert.severity],
        display: 'flex', justifyContent: 'space-between', alignItems: 'center'
      }}>
        <div>
          <div style={{ fontSize: '18px', fontWeight: 700, color: SEVERITY_COLOR[alert.severity] }}>
            {THREAT_ICONS[alert.threat_type]} {alert.threat_type.replace(/_/g, ' ')}
          </div>
          <SeverityBadge severity={alert.severity} />
        </div>
        <button onClick={onClose} style={{
          background: 'none', border: 'none', color: '#8b949e',
          fontSize: '20px', cursor: 'pointer'
        }}>✕</button>
      </div>

      <div style={{ padding: '16px', display: 'flex', flexDirection: 'column', gap: '16px' }}>
        {/* Meta */}
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '8px' }}>
          {[
            ['Source IP',   alert.src_ip],
            ['Target IP',   alert.dst_ip],
            ['Confidence',  `${(alert.confidence * 100).toFixed(0)}%`],
            ['Time',        new Date(alert.timestamp).toLocaleTimeString()],
          ].map(([k, v]) => (
            <div key={k} style={{ background: '#0d1117', borderRadius: '6px', padding: '10px' }}>
              <div style={{ fontSize: '10px', color: '#8b949e', textTransform: 'uppercase' }}>{k}</div>
              <div style={{ fontFamily: 'monospace', color: '#c9d1d9', fontSize: '13px', marginTop: '2px' }}>{v}</div>
            </div>
          ))}
        </div>

        {/* Description */}
        <div style={{ background: '#0d1117', borderRadius: '6px', padding: '12px' }}>
          <div style={{ fontSize: '11px', color: '#8b949e', marginBottom: '6px', textTransform: 'uppercase' }}>Description</div>
          <p style={{ color: '#c9d1d9', fontSize: '13px', margin: 0, lineHeight: 1.6 }}>{alert.description}</p>
        </div>

        {/* Evidence */}
        <div style={{ background: '#0d1117', borderRadius: '6px', padding: '12px' }}>
          <div style={{ fontSize: '11px', color: '#8b949e', marginBottom: '6px', textTransform: 'uppercase' }}>Evidence</div>
          <pre style={{ color: '#58a6ff', fontSize: '12px', margin: 0, overflowX: 'auto' }}>
            {JSON.stringify(alert.evidence, null, 2)}
          </pre>
        </div>

        {/* AI Explanation */}
        {ai ? (
          <div style={{ background: '#0d1117', borderRadius: '6px', padding: '12px', border: '1px solid #58a6ff30' }}>
            <div style={{ fontSize: '11px', color: '#58a6ff', marginBottom: '10px', textTransform: 'uppercase', fontWeight: 700 }}>
              🤖 AI Analysis
            </div>
            {[
              ['What is it?',          ai.what_is_it],
              ['Why dangerous?',        ai.why_dangerous],
              ["Attacker's goal",       ai.what_attacker_wants],
              ['Recommended actions',   ai.recommended_action],
              ['Severity rationale',    ai.severity_explanation],
            ].map(([k, v]) => (
              <div key={k} style={{ marginBottom: '10px' }}>
                <div style={{ fontSize: '11px', color: '#8b949e', fontWeight: 600 }}>{k}</div>
                <p style={{ color: '#c9d1d9', fontSize: '13px', margin: '4px 0 0', lineHeight: 1.6 }}>{v}</p>
              </div>
            ))}
          </div>
        ) : (
          <div style={{ background: '#0d1117', borderRadius: '6px', padding: '12px', textAlign: 'center', color: '#8b949e', fontSize: '13px' }}>
            AI explanation available for HIGH / CRITICAL alerts only
          </div>
        )}
      </div>
    </div>
  );
}

// ── Main App ──────────────────────────────────────────────────────────────────
export default function App() {
  const { alerts, connected, lastAlert } = useWebSocket();
  const [selected, setSelected]          = useState<ThreatAlert | null>(null);
  const [stats, setStats]                = useState<Stats | null>(null);
  const [activeTab, setActiveTab]        = useState<'feed' | 'charts'>('feed');

  // Fetch stats every 10s
  useEffect(() => {
    const load = async () => {
      try {
        const r = await fetch(`${API}/api/stats`);
        if (r.ok) setStats(await r.json());
      } catch {}
    };
    load();
    const iv = setInterval(load, 10_000);
    return () => clearInterval(iv);
  }, []);

  // Flash title on new CRITICAL alert
  useEffect(() => {
    if (lastAlert?.severity === 'CRITICAL') {
      document.title = '🚨 CRITICAL THREAT — AI Threat Dashboard';
      const t = setTimeout(() => { document.title = 'AI Threat Intelligence Dashboard'; }, 3000);
      return () => clearTimeout(t);
    }
  }, [lastAlert]);

  const totalAlerts    = stats?.total_alerts ?? 0;
  const criticalAlerts = stats?.by_severity?.CRITICAL ?? 0;
  const highAlerts     = stats?.by_severity?.HIGH ?? 0;
  const todayAlerts    = stats?.alerts_today ?? 0;

  const typeChartData = stats
    ? Object.entries(stats.by_threat_type).map(([name, value], i) => ({
        name: name.replace(/_/g, ' '), value,
        fill: THREAT_COLORS[i % THREAT_COLORS.length]
      }))
    : [];

  const severityChartData = stats
    ? Object.entries(stats.by_severity).map(([name, value]) => ({
        name, value, fill: SEVERITY_COLOR[name as Severity] || '#8b949e'
      }))
    : [];

  return (
    <div style={{
      background: '#0d1117', color: '#c9d1d9',
      minHeight: '100vh', fontFamily: "'Segoe UI', system-ui, sans-serif",
      display: 'flex', flexDirection: 'column'
    }}>
      <style>{`
        @keyframes slideIn { from { opacity: 0; transform: translateY(-8px); } to { opacity: 1; transform: translateY(0); } }
        * { box-sizing: border-box; }
        ::-webkit-scrollbar { width: 6px; } 
        ::-webkit-scrollbar-track { background: #0d1117; }
        ::-webkit-scrollbar-thumb { background: #30363d; border-radius: 3px; }
      `}</style>

      {/* Top bar */}
      <div style={{
        display: 'flex', alignItems: 'center', justifyContent: 'space-between',
        padding: '12px 24px', background: '#161b22',
        borderBottom: '1px solid #30363d'
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <span style={{ fontSize: '22px' }}>🛡️</span>
          <div>
            <div style={{ fontWeight: 800, fontSize: '16px', color: '#f0f6fc' }}>
              AI Threat Intelligence Dashboard
            </div>
            <div style={{ fontSize: '11px', color: '#8b949e' }}>
              Real-time network threat detection • Powered by AI
            </div>
          </div>
        </div>
        <div style={{ display: 'flex', gap: '8px' }}>
          <span style={{
            padding: '4px 12px', borderRadius: '20px', fontSize: '12px',
            background: connected ? 'rgba(39,174,96,0.15)' : 'rgba(231,76,60,0.15)',
            color: connected ? '#27ae60' : '#e74c3c',
            border: `1px solid ${connected ? '#27ae60' : '#e74c3c'}40`
          }}>
            {connected ? '● LIVE' : '○ OFFLINE'}
          </span>
        </div>
      </div>

      <StatusBar connected={connected} alertCount={alerts.length} wsClients={stats?.ws_clients ?? 0} />

      {/* Stat cards */}
      <div style={{ display: 'flex', gap: '12px', padding: '16px 24px', flexWrap: 'wrap' }}>
        <StatCard label="Total Alerts"    value={totalAlerts}    color="#58a6ff" sub="all time" />
        <StatCard label="Today"           value={todayAlerts}    color="#79c0ff" sub="last 24h" />
        <StatCard label="Critical"        value={criticalAlerts} color="#e74c3c" sub="severity" />
        <StatCard label="High"            value={highAlerts}     color="#e67e22" sub="severity" />
        <StatCard label="Session Alerts"  value={alerts.length}  color="#27ae60" sub="since connect" />
      </div>

      {/* Tab bar */}
      <div style={{ display: 'flex', gap: '0', padding: '0 24px', borderBottom: '1px solid #30363d' }}>
        {(['feed', 'charts'] as const).map(tab => (
          <button key={tab} onClick={() => setActiveTab(tab)} style={{
            background: 'none', border: 'none',
            borderBottom: activeTab === tab ? '2px solid #58a6ff' : '2px solid transparent',
            color: activeTab === tab ? '#58a6ff' : '#8b949e',
            padding: '10px 20px', cursor: 'pointer', fontSize: '13px',
            fontWeight: activeTab === tab ? 700 : 400, textTransform: 'capitalize'
          }}>
            {tab === 'feed' ? '📡 Live Threat Feed' : '📊 Analytics'}
          </button>
        ))}
      </div>

      {/* Content */}
      <div style={{ flex: 1, display: 'flex', overflow: 'hidden', minHeight: 0 }}>

        {activeTab === 'feed' && (
          <>
            {/* Alert list */}
            <div style={{
              flex: selected ? '1' : '1',
              overflowY: 'auto',
              minHeight: 0,
            }}>
              {/* Column headers */}
              <div style={{
                display: 'grid',
                gridTemplateColumns: '24px 130px 90px 120px 120px 1fr',
                gap: '12px', padding: '8px 16px',
                borderBottom: '1px solid #30363d',
                fontSize: '10px', color: '#8b949e',
                textTransform: 'uppercase', letterSpacing: '1px',
                background: '#161b22', position: 'sticky', top: 0, zIndex: 10
              }}>
                <span></span>
                <span>Source IP</span>
                <span>Severity</span>
                <span>Threat Type</span>
                <span>Time</span>
                <span>Description</span>
              </div>

              {alerts.length === 0 ? (
                <div style={{ textAlign: 'center', padding: '60px', color: '#8b949e' }}>
                  <div style={{ fontSize: '48px', marginBottom: '16px' }}>🛡️</div>
                  <div style={{ fontSize: '16px', fontWeight: 600 }}>Monitoring network traffic…</div>
                  <div style={{ fontSize: '13px', marginTop: '8px' }}>Threats will appear here in real-time</div>
                </div>
              ) : (
                alerts.map(a => (
                  <AlertRow
                    key={a.threat_id}
                    alert={a}
                    selected={selected?.threat_id === a.threat_id}
                    onClick={() => setSelected(selected?.threat_id === a.threat_id ? null : a)}
                  />
                ))
              )}
            </div>

            {/* Detail panel */}
            {selected && (
              <div style={{ width: '420px', minWidth: '420px', overflowY: 'auto' }}>
                <AlertDetail alert={selected} onClose={() => setSelected(null)} />
              </div>
            )}
          </>
        )}

        {activeTab === 'charts' && (
          <div style={{ flex: 1, overflowY: 'auto', padding: '24px', display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '24px' }}>

            {/* Threats by type */}
            <div style={{ background: '#161b22', borderRadius: '8px', padding: '20px', border: '1px solid #30363d' }}>
              <div style={{ fontWeight: 700, marginBottom: '16px', color: '#f0f6fc' }}>Alerts by Threat Type</div>
              <ResponsiveContainer width="100%" height={220}>
                <BarChart data={typeChartData}>
                  <XAxis dataKey="name" tick={{ fontSize: 10, fill: '#8b949e' }} />
                  <YAxis tick={{ fontSize: 10, fill: '#8b949e' }} />
                  <Tooltip
                    contentStyle={{ background: '#161b22', border: '1px solid #30363d', borderRadius: '6px' }}
                    labelStyle={{ color: '#c9d1d9' }}
                  />
                  <Bar dataKey="value" radius={[4,4,0,0]}>
                    {typeChartData.map((entry, i) => (
                      <Cell key={i} fill={entry.fill} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>

            {/* Severity distribution */}
            <div style={{ background: '#161b22', borderRadius: '8px', padding: '20px', border: '1px solid #30363d' }}>
              <div style={{ fontWeight: 700, marginBottom: '16px', color: '#f0f6fc' }}>Severity Distribution</div>
              <ResponsiveContainer width="100%" height={220}>
                <PieChart>
                  <Pie
                    data={severityChartData}
                    cx="50%" cy="50%"
                    innerRadius={60} outerRadius={90}
                    dataKey="value"
                    label={({ name, value }) => `${name}: ${value}`}
                    labelLine={{ stroke: '#30363d' }}
                  >
                    {severityChartData.map((entry, i) => (
                      <Cell key={i} fill={entry.fill} />
                    ))}
                  </Pie>
                  <Legend wrapperStyle={{ fontSize: '12px', color: '#8b949e' }} />
                  <Tooltip
                    contentStyle={{ background: '#161b22', border: '1px solid #30363d', borderRadius: '6px' }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>

            {/* Recent alerts mini-table */}
            <div style={{ background: '#161b22', borderRadius: '8px', padding: '20px', border: '1px solid #30363d', gridColumn: '1 / -1' }}>
              <div style={{ fontWeight: 700, marginBottom: '16px', color: '#f0f6fc' }}>Recent Alerts — Session</div>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
                <thead>
                  <tr style={{ borderBottom: '1px solid #30363d', color: '#8b949e', fontSize: '11px', textTransform: 'uppercase' }}>
                    {['Type', 'Severity', 'Source', 'Target', 'Confidence', 'Time'].map(h => (
                      <th key={h} style={{ padding: '8px 12px', textAlign: 'left', fontWeight: 500 }}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {alerts.slice(0, 20).map((a, i) => (
                    <tr key={a.threat_id}
                      style={{ borderBottom: '1px solid #21262d', background: i % 2 ? '#0d1117' : 'transparent' }}
                      onClick={() => { setActiveTab('feed'); setSelected(a); }}
                      onMouseEnter={e => (e.currentTarget.style.background = '#1c2128')}
                      onMouseLeave={e => (e.currentTarget.style.background = i % 2 ? '#0d1117' : 'transparent')}
                    >
                      <td style={{ padding: '8px 12px' }}>
                        {THREAT_ICONS[a.threat_type]} {a.threat_type.replace(/_/g, ' ')}
                      </td>
                      <td style={{ padding: '8px 12px' }}><SeverityBadge severity={a.severity} /></td>
                      <td style={{ padding: '8px 12px', fontFamily: 'monospace', fontSize: '12px' }}>{a.src_ip}</td>
                      <td style={{ padding: '8px 12px', fontFamily: 'monospace', fontSize: '12px' }}>{a.dst_ip}</td>
                      <td style={{ padding: '8px 12px' }}>{(a.confidence * 100).toFixed(0)}%</td>
                      <td style={{ padding: '8px 12px', color: '#8b949e' }}>{timeAgo(a.timestamp)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
