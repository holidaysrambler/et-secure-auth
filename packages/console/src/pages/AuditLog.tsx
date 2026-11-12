import React, { useEffect, useState } from 'react';

interface Log { id: string; key: string; result: string; created_at: string; user_id: string | null; ip: string | null }
const API = '/api';
const headers = () => ({ Authorization: `Bearer ${localStorage.getItem('sa_admin_token') ?? ''}`, 'Content-Type': 'application/json' });

export function AuditLogPage() {
  const [logs, setLogs]       = useState<Log[]>([]);
  const [total, setTotal]     = useState(0);
  const [page, setPage]       = useState(1);
  const [filterKey, setFilterKey]   = useState('');
  const [filterResult, setFilterResult] = useState('');
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    const qs = new URLSearchParams({ page: String(page), pageSize: '30', ...(filterKey && { key: filterKey }), ...(filterResult && { result: filterResult }) });
    const res = await fetch(`${API}/logs?${qs}`, { headers: headers() });
    const d = await res.json() as { logs: Log[]; total: number };
    setLogs(d.logs ?? []); setTotal(d.total ?? 0); setLoading(false);
  };
  useEffect(() => { void load(); }, [page, filterKey, filterResult]);

  return (
    <div style={{ padding: 32 }}>
      <h1 style={{ fontSize: 24, fontWeight: 700, marginBottom: 24 }}>Audit Logs</h1>

      <div style={{ display: 'flex', gap: 12, marginBottom: 20 }}>
        <input value={filterKey} onChange={(e) => { setFilterKey(e.target.value); setPage(1); }} placeholder="Filter by event key…" style={inp} />
        <select value={filterResult} onChange={(e) => { setFilterResult(e.target.value); setPage(1); }} style={{ ...inp, flex: 'none', width: 140 }}>
          <option value="">All results</option>
          <option value="Success">Success</option>
          <option value="Error">Error</option>
        </select>
      </div>

      {loading ? <p>Loading…</p> : (
        <>
          <div style={{ background: '#fff', borderRadius: 12, boxShadow: '0 2px 12px rgba(0,0,0,.06)', overflow: 'hidden' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
              <thead>
                <tr style={{ background: '#f5f5f7', borderBottom: '1px solid #e5e5ea' }}>
                  {['Timestamp', 'Event Key', 'Result', 'User', 'IP'].map((h) => (
                    <th key={h} style={{ padding: '10px 14px', textAlign: 'left', fontWeight: 600, color: '#6e6e73' }}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {logs.map((l) => (
                  <tr key={l.id} style={{ borderBottom: '1px solid #f0f0f0' }}>
                    <td style={{ padding: '10px 14px', color: '#6e6e73', whiteSpace: 'nowrap' }}>{new Date(l.created_at).toLocaleString()}</td>
                    <td style={{ padding: '10px 14px', fontFamily: 'monospace', fontWeight: 500 }}>{l.key}</td>
                    <td style={{ padding: '10px 14px' }}>
                      <span style={{ padding: '2px 8px', borderRadius: 20, fontSize: 11, fontWeight: 600, background: l.result === 'Success' ? '#e6f4ea' : '#fce8e6', color: l.result === 'Success' ? '#1e8e3e' : '#d93025' }}>
                        {l.result}
                      </span>
                    </td>
                    <td style={{ padding: '10px 14px', color: '#6e6e73', fontFamily: 'monospace', fontSize: 11 }}>{l.user_id ? l.user_id.slice(0, 10) + '…' : '—'}</td>
                    <td style={{ padding: '10px 14px', color: '#6e6e73' }}>{l.ip ?? '—'}</td>
                  </tr>
                ))}
                {!logs.length && <tr><td colSpan={5} style={{ padding: 32, textAlign: 'center', color: '#6e6e73' }}>No logs found</td></tr>}
              </tbody>
            </table>
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 16, fontSize: 13, color: '#6e6e73' }}>
            <span>{total} total events</span>
            <div style={{ display: 'flex', gap: 8 }}>
              <button onClick={() => setPage((p) => Math.max(1, p - 1))} disabled={page === 1} style={pgBtn}>← Prev</button>
              <span style={{ padding: '4px 8px' }}>Page {page}</span>
              <button onClick={() => setPage((p) => p + 1)} disabled={logs.length < 30} style={pgBtn}>Next →</button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

const inp: React.CSSProperties  = { flex: 1, padding: '10px 14px', border: '1.5px solid #d2d2d7', borderRadius: 8, fontSize: 14 };
const pgBtn: React.CSSProperties = { padding: '4px 10px', borderRadius: 6, border: '1px solid #d2d2d7', background: '#fff', cursor: 'pointer', fontSize: 12 };
