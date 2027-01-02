import { createContext, useContext, useEffect, useRef, useState, useCallback } from 'react'
import { getJSON, postJSON, postAction, setCsrfToken, humanBytes, uptime, ago } from './api.js'

// Lets any panel open the per-host DNS drill-down without prop drilling.
const HostContext = createContext(() => {})
const useOpenHost = () => useContext(HostContext)

// A hostname/IP rendered as a button that opens its DNS detail modal.
function HostLink({ ip, name, children }) {
  const open = useOpenHost()
  if (!ip) return <>{children ?? name}</>
  return (
    <button className="host-link" title="DNS activity for this host"
      onClick={() => open({ ip, name: name || ip })}>
      {children ?? name}
    </button>
  )
}

function Login({ onSuccess, noPassword }) {
  const [password, setPassword] = useState('')
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)

  async function submit(e) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    const res = await postJSON('/api/login', { password })
    setBusy(false)
    if (res.ok) {
      try {
        const body = await res.clone().json()
        setCsrfToken(body.csrf_token)
      } catch {
        // checkAuth re-reads it from /api/authstate in a moment anyway.
      }
      onSuccess()
    }
    else if (res.status === 429) {
      // Locked out after repeated failures. Saying so matters: otherwise a
      // correct password is rejected for 15 minutes with no explanation.
      const wait = Number(res.headers.get('Retry-After') || 0)
      const mins = Math.max(1, Math.ceil(wait / 60))
      setError(`Too many failed attempts. Try again in ${mins} min.`)
    } else setError('Incorrect password')
  }

  return (
    <div className="login-wrap">
      <form className="login" onSubmit={submit}>
        <div className="brand center">
          <span className="logo" />
          <h1>Bardcastle Firewall</h1>
        </div>
        {noPassword ? (
          <p className="msg">
            No password is set yet. On the firewall run:
            <code>sudo bardcastle-fw webui set-password</code>
          </p>
        ) : (
          <>
            <input
              type="password"
              placeholder="Password"
              value={password}
              autoFocus
              onChange={(e) => setPassword(e.target.value)}
            />
            {error && <div className="msg err">{error}</div>}
            <button disabled={busy || !password}>{busy ? '...' : 'Sign in'}</button>
          </>
        )}
      </form>
    </div>
  )
}

// Poll an endpoint on an interval; expose data, error, and loading state.
function usePoll(path, intervalMs = 8000) {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(true)

  const refresh = useCallback(() => {
    getJSON(path)
      .then((d) => { setData(d); setError(null) })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }, [path])

  useEffect(() => {
    refresh()
    const id = setInterval(refresh, intervalMs)
    return () => clearInterval(id)
  }, [refresh, intervalMs])

  return { data, error, loading, refresh }
}

function Panel({ title, error, loading, wide, children }) {
  return (
    <section className={wide ? 'panel wide' : 'panel'}>
      <h2>{title}</h2>
      {error ? (
        <div className="msg err">unavailable: {error}</div>
      ) : loading ? (
        <div className="msg">loading...</div>
      ) : (
        children
      )}
    </section>
  )
}

function SystemPanel() {
  const { data, error, loading } = usePoll('/api/status')
  const r = data?.resources || {}
  return (
    <Panel title="System" error={error} loading={loading}>
      <div className="kv">
        <span>Memory</span>
        <span>{r.mem_used_mb} / {r.mem_total_mb} MB ({r.mem_pct}%)</span>
        <span>Load</span>
        <span>{(r.load || []).join('  ')}</span>
        <span>Uptime</span>
        <span>{uptime(r.uptime_sec)}</span>
      </div>
      <div className="tscroll">
        <table>
          <thead><tr><th>Interface</th><th>State</th><th>Address</th></tr></thead>
          <tbody>
            {(data?.interfaces || []).map((i) => (
              <tr key={i.name}>
                <td>{i.name}</td>
                <td><span className={i.state === 'UP' ? 'dot up' : 'dot down'} />{i.state}</td>
                <td className="mono">{i.addresses.join(', ') || '-'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  )
}

function FirewallPanel() {
  const { data, error, loading } = usePoll('/api/firewall')
  return (
    <Panel title="Firewall" error={error} loading={loading}>
      <div className="kv">
        <span>Blocklist</span>
        <span>{data?.blocklist_v4?.toLocaleString()} IPv4 / {data?.blocklist_v6} IPv6</span>
      </div>
      <div className="tscroll">
        <table>
          <thead><tr><th>Rule</th><th>Chain</th><th className="num">Packets</th><th className="num">Bytes</th></tr></thead>
          <tbody>
            {(data?.counters || []).map((c, idx) => (
              <tr key={idx}>
                <td>{c.label}</td>
                <td className="mono">{c.chain}</td>
                <td className="num">{c.packets.toLocaleString()}</td>
                <td className="num">{humanBytes(c.bytes)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  )
}

function LeasesPanel() {
  const { data, error, loading } = usePoll('/api/leases')
  const leases = data?.leases || []
  return (
    <Panel title={`DHCP Leases (${leases.length})`} error={error} loading={loading}>
      <div className="tscroll">
        <table>
          <thead><tr><th>Hostname</th><th>IP</th><th>MAC</th></tr></thead>
          <tbody>
            {leases.map((l) => (
              <tr key={l.mac}>
                <td>
                  <HostLink ip={l.ip} name={l.hostname || l.ip}>
                    {l.hostname || <span className="muted">(none)</span>}
                  </HostLink>
                </td>
                <td className="mono"><HostLink ip={l.ip} name={l.hostname || l.ip}>{l.ip}</HostLink></td>
                <td className="mono muted">{l.mac}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  )
}

function VpnPanel() {
  const { data, error, loading } = usePoll('/api/vpn')
  const clients = data?.clients || []
  return (
    <Panel title="VPN" error={error} loading={loading}>
      <div className="kv">
        <span>Online now</span>
        <span>{data?.active_peers} / {data?.total_peers} connected</span>
      </div>
      <div className="tscroll">
        <table>
          <thead><tr><th>Client</th><th>VPN IP</th><th>Last seen</th><th className="num">Transfer</th></tr></thead>
          <tbody>
            {clients.map((c) => (
              <tr key={c.ip}>
                <td>
                  <span className={c.online ? 'dot up' : 'dot down'} />
                  <HostLink ip={c.ip} name={c.name}>{c.name}</HostLink>
                </td>
                <td className="mono">{c.ip}</td>
                <td className="muted">{c.online ? 'online' : ago(c.handshake)}</td>
                <td className="num mono muted">
                  {c.handshake ? `${humanBytes(c.rx)} / ${humanBytes(c.tx)}` : '-'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  )
}

function BandwidthPanel() {
  const { data, error, loading } = usePoll('/api/bandwidth', 30000)
  const days = data?.days || []
  const max = Math.max(1, ...days.map((d) => d.rx + d.tx))
  const H = 90
  return (
    <Panel title="WAN Bandwidth (daily)" error={error} loading={loading} wide>
      {data?.available === false ? (
        <div className="msg muted">vnstat not available yet (collecting data)</div>
      ) : (
        <>
          <div className="kv">
            <span>Interface</span>
            <span className="mono">{data?.interface || '-'}</span>
          </div>
          <div className="bars" style={{ height: H + 22 }}>
            {days.map((d) => {
              const rxH = Math.round((d.rx / max) * H)
              const txH = Math.round((d.tx / max) * H)
              return (
                <div className="bar-col" key={d.date} title={`${d.date}\n down ${humanBytes(d.rx)} / up ${humanBytes(d.tx)}`}>
                  <div className="bar-stack" style={{ height: H }}>
                    <div className="bar rx" style={{ height: rxH }} />
                    <div className="bar tx" style={{ height: txH }} />
                  </div>
                  <span className="bar-label">{d.date.slice(5)}</span>
                </div>
              )
            })}
            {days.length === 0 && <div className="msg muted">no data yet</div>}
          </div>
          <div className="legend">
            <span><span className="swatch rx" /> download</span>
            <span><span className="swatch tx" /> upload</span>
          </div>
        </>
      )}
    </Panel>
  )
}

function DnsPanel() {
  const { data, error, loading } = usePoll('/api/dns', 15000)
  if (data?.available === false) {
    return (
      <Panel title="DNS Activity" error={error} loading={loading} wide>
        <div className="msg muted">query logging is off or the journal is unreadable</div>
      </Panel>
    )
  }
  const domains = data?.top_domains || []
  const clients = data?.top_clients || []
  return (
    <Panel title="DNS Activity (last 2h)" error={error} loading={loading} wide>
      <div className="two-col">
        <div>
          <h3>Top domains</h3>
          <table>
            <tbody>
              {domains.map((d) => (
                <tr key={d.name}><td className="mono ellipsis">{d.name}</td><td className="num">{d.count}</td></tr>
              ))}
              {domains.length === 0 && <tr><td className="muted">no queries</td></tr>}
            </tbody>
          </table>
        </div>
        <div>
          <h3>Top clients</h3>
          <table>
            <tbody>
              {clients.map((c) => (
                <tr key={c.ip}>
                  <td className="ellipsis"><HostLink ip={c.ip} name={c.name}>{c.name}</HostLink></td>
                  <td className="num">{c.count}</td>
                </tr>
              ))}
              {clients.length === 0 && <tr><td className="muted">no queries</td></tr>}
            </tbody>
          </table>
        </div>
      </div>
    </Panel>
  )
}

function DnsBlockPanel() {
  const { data, error, loading, refresh } = usePoll('/api/dnsblock', 30000)
  const [busy, setBusy] = useState(null)
  const [actionError, setActionError] = useState(null)
  const [preset, setPreset] = useState('')

  // Keep the picker on whatever is configured until the operator changes it.
  useEffect(() => { if (data?.list) setPreset(data.list) }, [data?.list])

  async function act(action, list) {
    // Disabling throws the list away and unschedules the nightly refresh, so
    // it is the one action worth asking about.
    if (action === 'disable' &&
        !window.confirm('Turn off ad and tracker blocking? The list and the nightly update will be removed.')) {
      return
    }
    setBusy(action)
    setActionError(null)
    try {
      await postAction('/api/dnsblock/action', { action, list })
      refresh()
    } catch (e) {
      setActionError(e.message)
      refresh()
    } finally {
      setBusy(null)
    }
  }

  if (data?.available === false) {
    return (
      <Panel title="Ad and tracker blocking" error={error} loading={loading}>
        <div className="msg muted">{data.reason || 'not available'}</div>
      </Panel>
    )
  }

  const enabled = !!data?.enabled
  const paused = !!data?.paused
  const live = data?.live_check || {}
  const stats = data?.stats || { available: false }
  const statsWarning = data?.stats_health || null
  const state = !enabled ? 'off' : paused ? 'paused' : 'active'
  const stateClass = state === 'active' ? 'ok' : state === 'paused' ? 'warn' : 'muted'
  const working = busy !== null

  return (
    <Panel title="Ad and tracker blocking" error={error} loading={loading}>
      {/* Flat spans: .kv is a two-column grid styled on nth-child(odd/even). */}
      <div className="kv">
        <span>Status</span>
        <span className={stateClass}>
          {state === 'active' ? `blocking ${(data?.entries || 0).toLocaleString()} domains`
            : state === 'paused' ? 'paused, nothing blocked'
            : 'off'}
        </span>
        <span>List</span>
        <span>{data?.list || '-'}</span>
        <span>Last update</span>
        <span>{data?.updated ? ago(Date.parse(data.updated) / 1000) : 'never'}</span>
        <span>Nightly refresh</span>
        <span>{data?.scheduled ? '03:00' : 'not scheduled'}</span>
        <span>Always allowed</span>
        <span>{data?.allow_entries ?? 0}</span>
        <span>Extra blocked</span>
        <span>{data?.block_entries ?? 0}</span>
        {stats.available && <>
          <span>Blocked today</span>
          <span className={stats.today_blocked > 0 ? 'ok' : undefined}>
            {stats.today_blocked.toLocaleString()}
            {stats.today_rate > 0 && ` (${stats.today_rate}% of queries)`}
          </span>
          <span>Blocked all time</span>
          <span>{stats.total_blocked.toLocaleString()}</span>
        </>}
      </div>

      {/* Counts come from aggregates kept indefinitely, so they outlive the
          30 day log retention they were derived from. The health line matters
          because a counter that quietly stops moving looks exactly like a
          quiet network. */}
      {stats.available && stats.daily?.length > 1 && (
        <div className="bars" style={{ height: 70 + 22 }}>
          {stats.daily.map((d) => {
            const peak = Math.max(...stats.daily.map((x) => x.blocked), 1)
            return (
              <div className="bar-col" key={d.day}
                   title={`${d.day}\n${d.blocked.toLocaleString()} blocked of ${(d.blocked + d.queries).toLocaleString()} queries`}>
                <div className="bar-stack" style={{ height: 70 }}>
                  <div className="bar tx" style={{ height: Math.round((d.blocked / peak) * 70) }} />
                </div>
                <span className="bar-label">{d.day.slice(5)}</span>
              </div>
            )
          })}
        </div>
      )}

      {statsWarning && <div className="msg warn">{statsWarning}</div>}

      {/* A live query, so this reports what the resolver is doing rather than
          what the configuration says it should be doing. */}
      {enabled && live.domain && (
        <div className={`msg ${live.blocked ? 'ok' : 'err'}`}>
          {live.blocked
            ? `Verified: a sample blocked domain returns NXDOMAIN.`
            : `The resolver is not blocking its own sample domain. The list may not be loaded.`}
        </div>
      )}

      {actionError && <div className="msg err">{actionError}</div>}

      <div className="actions">
        {!enabled ? (
          <button className="primary" disabled={working}
                  onClick={() => act('enable')}>
            {busy === 'enable' ? 'Enabling...' : 'Turn on'}
          </button>
        ) : (
          <>
            {paused ? (
              <button className="primary" disabled={working}
                      onClick={() => act('resume')}>
                {busy === 'resume' ? 'Resuming...' : 'Resume'}
              </button>
            ) : (
              <button disabled={working} onClick={() => act('pause')}>
                {busy === 'pause' ? 'Pausing...' : 'Pause'}
              </button>
            )}
            <button disabled={working || paused} onClick={() => act('update')}>
              {busy === 'update' ? 'Updating...' : 'Update now'}
            </button>
            <button className="danger" disabled={working}
                    onClick={() => act('disable')}>
              {busy === 'disable' ? 'Turning off...' : 'Turn off'}
            </button>
          </>
        )}
      </div>

      {enabled && (
        <div className="actions">
          <select value={preset} disabled={working}
                  onChange={(e) => setPreset(e.target.value)}>
            {(data?.presets || []).map((p) => (
              <option key={p.name} value={p.name}>
                {p.name} ({p.expect.toLocaleString()} domains)
              </option>
            ))}
          </select>
          <button disabled={working || !preset || preset === data?.list}
                  onClick={() => act('use-list', preset)}>
            {busy === 'use-list' ? 'Switching...' : 'Switch list'}
          </button>
        </div>
      )}

      {enabled && (
        <div className="msg muted small">
          <div>{(data?.presets || []).find((p) => p.name === preset)?.description}</div>
          <div>
            Always-allow and extra-block entries are managed from the CLI:{' '}
            <code>bardcastle-fw dnsblock allow</code>{' / '}
            <code>bardcastle-fw dnsblock block</code>
          </div>
        </div>
      )}
    </Panel>
  )
}

function IdsPanel() {
  const { data, error, loading } = usePoll('/api/ids', 15000)
  if (data?.available === false) {
    return (
      <Panel title="Attacks / IDS" error={error} loading={loading} wide>
        <div className="msg muted">CrowdSec is not installed or not reachable</div>
      </Panel>
    )
  }
  const decisions = data?.decisions || []
  const alerts = data?.alerts || []
  const clean = decisions.length === 0 && alerts.length === 0
  return (
    <Panel title={`Attacks / IDS${data?.active_bans ? ` (${data.active_bans} active bans)` : ''}`} error={error} loading={loading} wide>
      {clean ? (
        <div className="msg ok">No attacks detected. No active bans.</div>
      ) : (
        <>
          {decisions.length > 0 && (
            <>
              <h3>Currently banned</h3>
              <div className="tscroll">
                <table>
                  <thead><tr><th>Source IP</th><th>Country</th><th>Reason</th><th>Expires</th></tr></thead>
                  <tbody>
                    {decisions.map((d, i) => (
                      <tr key={i}>
                        <td className="mono">{d.ip}</td>
                        <td>{d.country || '-'}</td>
                        <td className="ellipsis">{(d.scenario || '').split('/').pop()}</td>
                        <td className="muted">{d.expires}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
          {alerts.length > 0 && (
            <>
              <h3>Recent alerts</h3>
              <div className="tscroll">
                <table>
                  <thead><tr><th>Source IP</th><th>Country</th><th>Scenario</th><th className="num">Events</th><th>When</th></tr></thead>
                  <tbody>
                    {alerts.map((a) => (
                      <tr key={a.id}>
                        <td className="mono">{a.ip}</td>
                        <td>{a.country || '-'}</td>
                        <td className="ellipsis">{(a.scenario || '').split('/').pop()}</td>
                        <td className="num">{a.events}</td>
                        <td className="muted mono">{a.when}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </>
      )}
    </Panel>
  )
}

const EVENT_LABEL = {
  new_device: 'New device', blocked_ip: 'Blocked IP', vpn_connect: 'VPN connect',
  vpn_disconnect: 'VPN disconnect', ids_alert: 'IDS alert', dhcp_lease: 'DHCP lease',
  service_restart: 'Service restart', config_change: 'Config change',
  blocklist_update: 'Blocklist update', login_attempt: 'Login attempt',
}

const DHCP_ACTION = { add: 'New lease', old: 'Lease renewed', del: 'Lease released' }

// Turn a structured event into one readable sentence. Falls back to a compact
// key: value rendering (never raw JSON) for shapes we do not special-case.
function describeEvent(type, data) {
  const d = data || {}
  const host = d.hostname || d.client_name || d.mac
  const at = d.ip || d.client_ip
  const where = host && at ? `${host} (${at})` : (host || at || '')
  switch (type) {
    case 'dhcp_lease':
      return `${DHCP_ACTION[d.action] || 'Lease'}: ${where || d.mac || 'unknown device'}`
    case 'new_device':
      return `New device joined: ${where || 'unknown'}`
    case 'vpn_connect':
      return `VPN connected: ${where || 'client'}`
    case 'vpn_disconnect':
      return `VPN disconnected: ${where || 'client'}`
    case 'blocked_ip':
      return `Blocked ${d.ip || 'IP'}${d.reason ? ` (${d.reason})` : ''}`
    case 'ids_alert':
      return `IDS alert${d.scenario ? `: ${String(d.scenario).split('/').pop()}` : ''}` +
        `${d.source || d.ip ? ` from ${d.source || d.ip}` : ''}`
    case 'blocklist_update':
      return `Blocklist updated${d.count != null ? `: ${Number(d.count).toLocaleString()} entries` : ''}` +
        `${d.source ? ` (${d.source})` : ''}`
    case 'service_restart':
      return `Service restarted${d.service ? `: ${d.service}` : ''}`
    case 'login_attempt':
      return `Login ${d.success ? 'succeeded' : 'failed'}${d.user ? ` for ${d.user}` : ''}` +
        `${d.ip ? ` from ${d.ip}` : ''}`
    case 'config_change': {
      const mod = d.module || 'system'
      if (d.module === 'vpn' && d.action === 'set_admin')
        return `VPN client ${d.client} ${d.admin ? 'granted' : 'revoked'} dashboard access`
      if (d.action === 'apply') return `${mod} configuration applied`
      return `${mod} configuration changed${d.action ? ` (${d.action})` : ''}`
    }
    default: {
      const parts = Object.entries(d).map(([k, v]) => `${k}: ${v}`)
      return parts.join(', ') || '(no details)'
    }
  }
}

function EventRow({ e }) {
  return (
    <div className="event">
      <span className={`tag t-${e.type}`}>{EVENT_LABEL[e.type] || e.type}</span>
      <span className="etime mono muted">{(e.timestamp || '').slice(0, 19).replace('T', ' ')}</span>
      <span className="edata" title={JSON.stringify(e.data)}>{describeEvent(e.type, e.data)}</span>
    </div>
  )
}

// Live event feed: fetch the recent backlog once, then stream new events over
// SSE (falls back to nothing extra if the stream drops; the browser retries).
function EventsPanel() {
  const [events, setEvents] = useState([])
  const [error, setError] = useState(null)
  const [live, setLive] = useState(false)
  const [loading, setLoading] = useState(true)
  const seen = useRef(new Set())

  const add = useCallback((e) => {
    const key = `${e.timestamp}|${e.type}|${JSON.stringify(e.data)}`
    if (seen.current.has(key)) return
    seen.current.add(key)
    setEvents((prev) => [e, ...prev].slice(0, 100))
  }, [])

  useEffect(() => {
    let es
    getJSON('/api/events?limit=40')
      .then((d) => { (d.events || []).slice().reverse().forEach(add) })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))

    es = new EventSource('/api/events/stream')
    es.onopen = () => setLive(true)
    es.onmessage = (ev) => {
      try { add(JSON.parse(ev.data)) } catch { /* ignore malformed */ }
    }
    es.onerror = () => setLive(false) // browser auto-reconnects
    return () => es && es.close()
  }, [add])

  return (
    <Panel title={<>Live Events <span className={live ? 'dot up' : 'dot down'} title={live ? 'streaming' : 'reconnecting'} /></>} error={error} loading={loading} wide>
      <div className="feed">
        {events.map((e, idx) => <EventRow e={e} key={idx} />)}
        {events.length === 0 && <div className="msg muted">no events yet</div>}
      </div>
    </Panel>
  )
}

// Per-host DNS drill-down. Fetched once on open (with a manual refresh);
// closes on backdrop click or Escape.
function HostModal({ host, onClose }) {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(true)

  const load = useCallback(() => {
    setLoading(true)
    getJSON(`/api/dns/host?ip=${encodeURIComponent(host.ip)}`)
      .then((d) => { setData(d); setError(null) })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }, [host.ip])

  useEffect(() => { load() }, [load])
  useEffect(() => {
    const onKey = (e) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  const domains = data?.top_domains || []
  const types = data?.types || []
  const recent = data?.recent || []

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <header className="modal-head">
          <div>
            <h2>{host.name}</h2>
            <span className="mono muted">{host.ip}</span>
          </div>
          <div className="modal-actions">
            <button className="ghost" onClick={load} title="Refresh">Refresh</button>
            <button className="ghost" onClick={onClose} title="Close">Close</button>
          </div>
        </header>

        {error ? (
          <div className="msg err">unavailable: {error}</div>
        ) : loading && !data ? (
          <div className="msg">loading...</div>
        ) : data?.available === false ? (
          <div className="msg muted">no query log available (logging off or unreadable)</div>
        ) : data?.total === 0 ? (
          <div className="msg muted">no DNS queries from this host in the last 6h</div>
        ) : (
          <>
            <div className="kv">
              <span>Total queries (6h)</span>
              <span>{data?.total?.toLocaleString()}</span>
              <span>Query types</span>
              <span className="chips">
                {types.map((t) => (
                  <span className="chip" key={t.name}>{t.name} {t.count}</span>
                ))}
              </span>
            </div>
            <div className="two-col">
              <div>
                <h3>Top domains</h3>
                <div className="tscroll">
                  <table>
                    <tbody>
                      {domains.map((d) => (
                        <tr key={d.name}>
                          <td className="mono ellipsis">{d.name}</td>
                          <td className="num">{d.count}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
              <div>
                <h3>Recent queries</h3>
                <div className="feed">
                  {recent.map((q, i) => (
                    <div className="event" key={i}>
                      <span className="etime mono muted">{q.time}</span>
                      <span className="tag">{q.type}</span>
                      <span className="edata mono">{q.name}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  )
}

export default function App() {
  const [now, setNow] = useState(new Date())
  const [auth, setAuth] = useState(null) // null=loading, {authenticated, password_set}
  const [host, setHost] = useState(null) // selected host for the DNS modal

  const checkAuth = useCallback(() => {
    getJSON('/api/authstate')
      .then((d) => { setCsrfToken(d.csrf_token); setAuth(d) })
      .catch(() => setAuth({ authenticated: false }))
  }, [])

  useEffect(() => { checkAuth() }, [checkAuth])
  useEffect(() => {
    const id = setInterval(() => setNow(new Date()), 1000)
    return () => clearInterval(id)
  }, [])

  async function logout() {
    await postJSON('/api/logout', {})
    setCsrfToken(null)
    setAuth({ authenticated: false, password_set: true })
  }

  if (auth === null) return <div className="login-wrap"><div className="msg">loading...</div></div>
  if (!auth.authenticated) {
    return <Login onSuccess={checkAuth} noPassword={auth.password_set === false} />
  }

  return (
    <HostContext.Provider value={setHost}>
      <div className="app">
        <header>
          <div className="brand">
            <span className="logo" />
            <h1>Bardcastle Firewall</h1>
          </div>
          <div className="header-right">
            <span className="clock mono">{now.toLocaleTimeString()}</span>
            <button className="logout" onClick={logout}>Sign out</button>
          </div>
        </header>
        <main>
          <BandwidthPanel />
          <IdsPanel />
          <SystemPanel />
          <FirewallPanel />
          <VpnPanel />
          <DnsPanel />
        <DnsBlockPanel />
          <LeasesPanel />
          <EventsPanel />
        </main>
        <footer>
          Read-only apart from ad and tracker blocking. Firewall, VPN and network management stays in the CLI.
        </footer>
      </div>
      {host && <HostModal host={host} onClose={() => setHost(null)} />}
    </HostContext.Provider>
  )
}
