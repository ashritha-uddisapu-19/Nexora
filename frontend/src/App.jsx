
import { useEffect, useState } from 'react';
import {
  BrowserRouter,
  Navigate,
  Route,
  Routes,
  useLocation
} from 'react-router-dom';
import {
  Activity, AlertTriangle, ShieldAlert, ShieldCheck,
  Server, Globe, Clock, Search, RefreshCw, Download,
  FileText, CircleHelp, Zap, Database, Filter,
  ArrowUpRight, ArrowDownRight, Eye, Settings as SettingsIcon,
  CheckCircle2, XCircle, Info, Network, Radio
} from 'lucide-react';
import {
  ResponsiveContainer, AreaChart, Area, XAxis, YAxis,
  CartesianGrid, Tooltip, PieChart, Pie, Cell,
  BarChart, Bar, Legend
} from 'recharts';

import DashboardLayout from './layouts/DashboardLayout';
import { api } from './services/api';

const COLORS = ['#f05252', '#f59e0b', '#38bdf8', '#64748b', '#a78bfa', '#475569'];

function useApi(loader, dependencies = []) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const refresh = async () => {
    setLoading(true);
    setError('');
    try {
      const result = await loader();
      setData(result);
    } catch (err) {
      setError(err.message || 'Unable to load data');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    refresh();
  }, dependencies);

  return { data, loading, error, refresh };
}

function PageHeader({ eyebrow, title, description, action }) {
  return (
    <div className="page-heading">
      <div>
        <div className="eyebrow">{eyebrow}</div>
        <h1>{title}</h1>
        <p>{description}</p>
      </div>
      {action}
    </div>
  );
}

function LoadingState() {
  return <div className="state-panel"><Activity className="spin" /> Loading security data...</div>;
}

function ErrorState({ message, retry }) {
  return (
    <div className="state-panel error-state">
      <XCircle />
      <strong>Unable to load data</strong>
      <span>{message}</span>
      <button className="primary-button" onClick={retry}>Try again</button>
    </div>
  );
}

function EmptyState({ message = 'No records match your filters.' }) {
  return <div className="state-panel"><Info />{message}</div>;
}

function Metric({ title, value, icon: Icon, tone, subtitle }) {
  return (
    <div className="metric-card">
      <div className="metric-top">
        <span>{title}</span>
        <div className={`metric-icon ${tone}`}><Icon size={19} /></div>
      </div>
      <div className="metric-value">{Number(value || 0).toLocaleString()}</div>
      <div className="metric-footer">{subtitle}</div>
    </div>
  );
}

function Panel({ title, subtitle, children, action }) {
  return (
    <section className="panel">
      <div className="panel-heading">
        <div><h3>{title}</h3>{subtitle && <p>{subtitle}</p>}</div>
        {action}
      </div>
      {children}
    </section>
  );
}

function ChartTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="chart-tooltip">
      <strong>{label}</strong>
      {payload.map((entry) => (
        <div key={entry.dataKey}>
          {entry.name || entry.dataKey}: {Number(entry.value).toLocaleString()}
        </div>
      ))}
    </div>
  );
}

function Overview() {
  const { data, loading, error, refresh } = useApi(api.overview);
  const [health, setHealth] = useState(null);

  useEffect(() => {
    api.health().then(setHealth).catch(() => setHealth(null));
  }, []);

  if (loading) return <LoadingState />;
  if (error) return <ErrorState message={error} retry={refresh} />;

  const d = data?.data || {};
  const synthetic = data?.synthetic;

  return (
    <>
      <PageHeader
        eyebrow="SECURITY OVERVIEW"
        title="Security operations overview"
        description="Monitor telemetry, alert activity and security posture."
        action={<button className="secondary-button" onClick={refresh}><RefreshCw size={15} /> Refresh</button>}
      />

      <div className="notice-bar">
        <Info size={16} />
        <span>
          {synthetic
            ? 'You are viewing synthetic load-test telemetry. Metrics are for platform testing, not real security incidents.'
            : 'You are viewing the available normalized telemetry dataset.'}
        </span>
        <span className="dataset-tag">{data?.dataset || 'Dataset'}</span>
      </div>

      <div className="metric-grid">
        <Metric title="Total Events" value={d.total_events} icon={Database} tone="cyan" subtitle="Records in active dataset" />
        <Metric title="Alert-like Events" value={d.total_alerts} icon={ShieldAlert} tone="orange" subtitle="Rule-based event selection" />
        <Metric title="Critical Alerts" value={d.critical_alerts} icon={AlertTriangle} tone="red" subtitle="Events marked Critical" />
        <Metric title="Blocked Events" value={d.blocked_events} icon={ShieldCheck} tone="green" subtitle="Blocked / denied / dropped" />
      </div>

      <div className="analytics-grid">
        <Panel title="Event activity" subtitle="Events grouped by available timestamp hour">
          <div className="chart-area">
            {d.timeline?.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={d.timeline}>
                  <defs>
                    <linearGradient id="eventsFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#22d3ee" stopOpacity={0.3} />
                      <stop offset="100%" stopColor="#22d3ee" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="#26364a" strokeDasharray="3 3" />
                  <XAxis dataKey="time" tick={{ fill: '#8293a8', fontSize: 10 }} hide />
                  <YAxis tick={{ fill: '#8293a8', fontSize: 10 }} />
                  <Tooltip content={<ChartTooltip />} />
                  <Area type="monotone" dataKey="events" stroke="#22d3ee" fill="url(#eventsFill)" strokeWidth={2} />
                </AreaChart>
              </ResponsiveContainer>
            ) : <EmptyState message="No valid timestamps available for the activity chart." />}
          </div>
        </Panel>

        <Panel title="Severity distribution" subtitle="Severity values in the dataset">
          <div className="chart-area donut-area">
            {d.severity_distribution?.some(x => x.value > 0) ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={d.severity_distribution.filter(x => x.value > 0)} dataKey="value" nameKey="name" innerRadius={57} outerRadius={83} paddingAngle={3}>
                    {d.severity_distribution.filter(x => x.value > 0).map((entry, i) => (
                      <Cell key={entry.name} fill={COLORS[i % COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip content={<ChartTooltip />} />
                  <Legend />
                </PieChart>
              </ResponsiveContainer>
            ) : <EmptyState />}
          </div>
        </Panel>
      </div>

      <div className="analytics-grid">
        <Panel title="Events by source" subtitle="Telemetry volume by collector">
          <div className="chart-area">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={d.source_distribution || []} layout="vertical">
                <CartesianGrid stroke="#26364a" strokeDasharray="3 3" />
                <XAxis type="number" tick={{ fill: '#8293a8', fontSize: 10 }} />
                <YAxis type="category" dataKey="name" width={100} tick={{ fill: '#a9b8ca', fontSize: 10 }} />
                <Tooltip content={<ChartTooltip />} />
                <Bar dataKey="value" fill="#22d3ee" radius={[0, 5, 5, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel title="Top source IPs" subtitle="Most frequently observed source addresses">
          <div className="rank-list">
            {(d.top_source_ips || []).slice(0, 8).map((item, i) => (
              <div className="rank-row" key={item.ip}>
                <span className="rank-number">{i + 1}</span>
                <code>{item.ip}</code>
                <strong>{item.count.toLocaleString()}</strong>
              </div>
            ))}
            {!d.top_source_ips?.length && <EmptyState />}
          </div>
        </Panel>
      </div>

      <div className="metric-grid lower-metrics">
        <Metric title="High Alerts" value={d.high_alerts} icon={AlertTriangle} tone="orange" subtitle="Marked High in source data" />
        <Metric title="Telemetry Sources" value={d.source_count} icon={Radio} tone="purple" subtitle="Distinct source categories" />
        <Metric title="API Status" value={health?.status === 'healthy' ? 'Online' : '—'} icon={Activity} tone="green" subtitle="Backend connectivity" />
        <Metric title="Data Mode" value={synthetic ? 'Synthetic' : 'Normalized'} icon={Database} tone="cyan" subtitle="Active dataset type" />
      </div>
    </>
  );
}

function SeverityBadge({ value }) {
  const severity = (value || 'Unknown').toLowerCase();
  return <span className={`severity-badge ${severity}`}>{value || 'Unknown'}</span>;
}

function DataTable({ columns, rows, emptyMessage }) {
  if (!rows?.length) return <EmptyState message={emptyMessage} />;
  return (
    <div className="table-wrapper">
      <table>
        <thead><tr>{columns.map(col => <th key={col.key}>{col.label}</th>)}</tr></thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={row.id || row.indicator || row.host || row.source_ip || i}>
              {columns.map(col => (
                <td key={col.key}>
                  {col.render ? col.render(row[col.key], row) : String(row[col.key] ?? '—')}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function usePagedData(endpoint, filters) {
  const [page, setPage] = useState(1);
  const [perPage] = useState(25);
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = async () => {
    setLoading(true);
    setError('');
    try {
      const result = await endpoint({ ...filters, page, per_page: perPage });
      setData(result);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { setPage(1); }, [filters.search, filters.source, filters.severity, filters.action, filters.category]);
  useEffect(() => { load(); }, [page, filters.search, filters.source, filters.severity, filters.action, filters.category]);

  return { data, loading, error, page, setPage, load };
}

function FilterBar({ search, setSearch, severity, setSeverity, source, setSource, children }) {
  return (
    <div className="filter-bar">
      <div className="search-field">
        <Search size={16} />
        <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Search IP, host, message..." />
      </div>
      <select value={severity} onChange={e => setSeverity(e.target.value)}>
        <option value="">All severities</option>
        {['Critical', 'High', 'Medium', 'Low', 'Informational', 'Unknown'].map(x => <option key={x}>{x}</option>)}
      </select>
      <select value={source} onChange={e => setSource(e.target.value)}>
        <option value="">All sources</option>
        {['authentication', 'endpoint', 'firewall', 'suricata'].map(x => <option key={x}>{x}</option>)}
      </select>
      {children}
    </div>
  );
}

function Pagination({ pagination, page, setPage }) {
  if (!pagination || pagination.pages <= 1) return null;
  return (
    <div className="pagination">
      <span>{pagination.total.toLocaleString()} records · Page {page} of {pagination.pages}</span>
      <div>
        <button disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button>
        <button disabled={page >= pagination.pages} onClick={() => setPage(page + 1)}>Next</button>
      </div>
    </div>
  );
}

function RecordPage({ title, eyebrow, description, endpoint, kind = 'events' }) {
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [source, setSource] = useState('');
  const [action, setAction] = useState('');
  const filters = { search, severity, source, action };
  const result = usePagedData(endpoint, filters);
  const rows = result.data?.items || [];

  const columns = kind === 'incidents' ? [
    { key: 'source_ip', label: 'SOURCE IP' },
    { key: 'event_count', label: 'EVENT COUNT' },
    { key: 'risk_level', label: 'RISK', render: v => <SeverityBadge value={v} /> },
    { key: 'risk_score', label: 'RISK SCORE' },
    { key: 'first_seen', label: 'FIRST SEEN' },
    { key: 'last_seen', label: 'LAST SEEN' },
    { key: 'status', label: 'STATUS' }
  ] : kind === 'assets' ? [
    { key: 'host', label: 'HOST' },
    { key: 'event_count', label: 'EVENTS' },
    { key: 'risk_level', label: 'RISK', render: v => <SeverityBadge value={v} /> },
    { key: 'highest_risk', label: 'HIGHEST SCORE' },
    { key: 'criticality', label: 'CRITICALITY' },
    { key: 'sources', label: 'SOURCES', render: v => v?.join(', ') }
  ] : kind === 'threats' ? [
    { key: 'indicator', label: 'INDICATOR' },
    { key: 'type', label: 'TYPE' },
    { key: 'observed_alerts', label: 'OBSERVED ALERTS' },
    { key: 'reputation', label: 'REPUTATION' },
    { key: 'source', label: 'SOURCE' }
  ] : [
    { key: 'timestamp', label: 'TIMESTAMP' },
    { key: 'source', label: 'SOURCE' },
    { key: 'event_type', label: 'EVENT TYPE' },
    { key: 'src_ip', label: 'SOURCE IP' },
    { key: 'dest_ip', label: 'DESTINATION IP' },
    { key: 'severity', label: 'SEVERITY', render: v => <SeverityBadge value={v} /> },
    { key: 'risk_score', label: 'RISK SCORE' },
    { key: 'action', label: 'ACTION' },
    { key: 'message', label: 'MESSAGE' }
  ];

  return (
    <>
      <PageHeader eyebrow={eyebrow} title={title} description={description} />
      {kind === 'incidents' && <div className="notice-bar"><Info size={16} /> Candidate groupings based on shared source IP. These are not confirmed incidents.</div>}
      {kind === 'threats' && <div className="notice-bar"><Info size={16} /> Indicators are extracted from local telemetry. Reputation is unverified; no external lookup is configured.</div>}
      <FilterBar search={search} setSearch={setSearch} severity={severity} setSeverity={setSeverity} source={source} setSource={setSource}>
        {kind === 'events' && <select value={action} onChange={e => setAction(e.target.value)}><option value="">All actions</option><option value="BLOCK">Blocked</option><option value="ALLOW">Allowed</option><option value="FAIL">Failed</option><option value="SUCCESS">Success</option></select>}
      </FilterBar>
      <Panel title={`${title} records`} subtitle="Data loaded from the Nexora API">
        {result.loading ? <LoadingState /> : result.error ? <ErrorState message={result.error} retry={result.load} /> : (
          <>
            <DataTable columns={columns} rows={rows} />
            <Pagination pagination={result.data?.pagination} page={result.page} setPage={result.setPage} />
          </>
        )}
      </Panel>
    </>
  );
}

function Alerts() {
  return <RecordPage title="Alert management" eyebrow="DETECTION & TRIAGE" description="Review alert-like events, severity and heuristic risk scores." endpoint={api.alerts} kind="alerts" />;
}

function Incidents() {
  return <RecordPage title="Incident explorer" eyebrow="INVESTIGATION" description="Explore candidate event groupings for investigation." endpoint={api.incidents} kind="incidents" />;
}

function Events() {
  return <RecordPage title="Security events" eyebrow="TELEMETRY EXPLORER" description="Search, filter and inspect normalized security telemetry." endpoint={api.events} kind="events" />;
}

function Assets() {
  return <RecordPage title="Asset intelligence" eyebrow="ENVIRONMENT" description="Hosts observed in the available telemetry. Criticality is not yet assigned." endpoint={api.assets} kind="assets" />;
}

function Threats() {
  return <RecordPage title="Threat intelligence" eyebrow="INDICATORS" description="IP indicators extracted from local alert-like events." endpoint={api.threatIntelligence} kind="threats" />;
}

function Analytics() {
  const { data, loading, error, refresh } = useApi(api.analytics);
  if (loading) return <LoadingState />;
  if (error) return <ErrorState message={error} retry={refresh} />;

  const d = data?.data || {};
  return (
    <>
      <PageHeader eyebrow="SECURITY INSIGHTS" title="Security analytics" description="Explore telemetry volume, severity and source distribution." action={<button className="secondary-button" onClick={refresh}><RefreshCw size={15} /> Refresh</button>} />
      <div className="analytics-grid">
        <Panel title="Event timeline" subtitle="Timestamp-based event counts">
          <div className="chart-area"><ResponsiveContainer width="100%" height="100%"><AreaChart data={d.timeline || []}><CartesianGrid stroke="#26364a" strokeDasharray="3 3" /><XAxis dataKey="time" hide /><YAxis tick={{ fill: '#8293a8', fontSize: 10 }} /><Tooltip content={<ChartTooltip />} /><Area dataKey="events" stroke="#22d3ee" fill="#22d3ee" fillOpacity={0.15} /></AreaChart></ResponsiveContainer></div>
        </Panel>
        <Panel title="Severity distribution" subtitle="Source severity values">
          <div className="chart-area"><ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={(d.severity_distribution || []).filter(x => x.value)} dataKey="value" nameKey="name" outerRadius={90} innerRadius={55}>{(d.severity_distribution || []).filter(x => x.value).map((x, i) => <Cell key={x.name} fill={COLORS[i % COLORS.length]} />)}</Pie><Tooltip content={<ChartTooltip />} /><Legend /></PieChart></ResponsiveContainer></div>
        </Panel>
      </div>
      <div className="analytics-grid">
        <Panel title="Top source IPs" subtitle="Most frequently observed addresses">
          <div className="chart-area"><ResponsiveContainer width="100%" height="100%"><BarChart data={d.top_source_ips || []}><CartesianGrid stroke="#26364a" strokeDasharray="3 3" /><XAxis dataKey="ip" hide /><YAxis tick={{ fill: '#8293a8', fontSize: 10 }} /><Tooltip content={<ChartTooltip />} /><Bar dataKey="count" fill="#a78bfa" radius={[4, 4, 0, 0]} /></BarChart></ResponsiveContainer></div>
        </Panel>
        <Panel title="Category distribution" subtitle="Event categories">
          <div className="rank-list">{(d.category_distribution || []).map((x, i) => <div className="rank-row" key={x.name}><span className="rank-number">{i + 1}</span><span>{x.name}</span><strong>{x.value.toLocaleString()}</strong></div>)}</div>
        </Panel>
      </div>
    </>
  );
}

function Reports() {
  const { data, loading, error, refresh } = useApi(api.reports);
  const download = () => {
    if (!data) return;
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'nexora-security-summary.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  if (loading) return <LoadingState />;
  if (error) return <ErrorState message={error} retry={refresh} />;

  const s = data?.summary || {};
  return (
    <>
      <PageHeader eyebrow="REPORTING" title="Security reports" description="Generate a summary of the currently loaded dataset." action={<button className="primary-button" onClick={download}><Download size={15} /> Export JSON</button>} />
      <div className="notice-bar"><Info size={16} /> This report summarizes the active dataset; it is not an incident-response or compliance certification report.</div>
      <div className="metric-grid">
        <Metric title="Events" value={s.total_events} icon={Database} tone="cyan" subtitle="Dataset records" />
        <Metric title="Alert-like Events" value={s.total_alerts} icon={ShieldAlert} tone="orange" subtitle="Heuristic event selection" />
        <Metric title="Critical" value={s.critical_alerts} icon={AlertTriangle} tone="red" subtitle="Marked Critical" />
        <Metric title="Blocked" value={s.blocked_events} icon={ShieldCheck} tone="green" subtitle="Blocked actions" />
      </div>
      <Panel title="Report metadata" subtitle="Generated summary details">
        <div className="detail-list">
          <div><span>Dataset</span><strong>{data.dataset}</strong></div>
          <div><span>Synthetic dataset</span><strong>{data.synthetic ? 'Yes' : 'No'}</strong></div>
          <div><span>Generated at</span><strong>{data.generated_at}</strong></div>
        </div>
      </Panel>
    </>
  );
}

function SettingsPage() {
  const { data, loading, error, refresh } = useApi(api.health);
  return (
    <>
      <PageHeader eyebrow="CONFIGURATION" title="System settings" description="Inspect the current local Nexora environment." action={<button className="secondary-button" onClick={refresh}><RefreshCw size={15} /> Refresh status</button>} />
      {loading ? <LoadingState /> : error ? <ErrorState message={error} retry={refresh} /> : (
        <Panel title="Backend connection" subtitle="Local Flask API health">
          <div className="detail-list">
            <div><span>Status</span><strong className="success-text">{data.status}</strong></div>
            <div><span>API message</span><strong>{data.message}</strong></div>
            <div><span>Dataset</span><strong>{data.dataset}</strong></div>
            <div><span>Records loaded</span><strong>{Number(data.records_loaded).toLocaleString()}</strong></div>
            <div><span>Synthetic</span><strong>{data.synthetic ? 'Yes' : 'No'}</strong></div>
            <div><span>Loaded at</span><strong>{data.loaded_at}</strong></div>
          </div>
        </Panel>
      )}
      <div className="notice-bar"><Info size={16} /> External threat feeds, user authentication, persistent analyst feedback and trained ML models are not configured in this local build.</div>
    </>
  );
}

function AppRoutes() {
  const location = useLocation();

  useEffect(() => {
    window.scrollTo(0, 0);
  }, [location.pathname]);

  return (
    <DashboardLayout>
      <Routes>
        <Route path="/" element={<Overview />} />
        <Route path="/alerts" element={<Alerts />} />
        <Route path="/incidents" element={<Incidents />} />
        <Route path="/analytics" element={<Analytics />} />
        <Route path="/events" element={<Events />} />
        <Route path="/assets" element={<Assets />} />
        <Route path="/threat-intelligence" element={<Threats />} />
        <Route path="/reports" element={<Reports />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </DashboardLayout>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AppRoutes />
    </BrowserRouter>
  );
}
