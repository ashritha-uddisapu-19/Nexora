
import {
  Activity,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  ArrowUpRight,
  ArrowDownRight,
  Clock,
  MoreHorizontal
} from 'lucide-react';

import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell
} from 'recharts';

const activityData = [
  { time: '00:00', events: 120, threats: 20 },
  { time: '04:00', events: 180, threats: 35 },
  { time: '08:00', events: 320, threats: 65 },
  { time: '12:00', events: 250, threats: 45 },
  { time: '16:00', events: 410, threats: 90 },
  { time: '20:00', events: 350, threats: 70 },
  { time: '23:59', events: 480, threats: 110 }
];

const severityData = [
  { name: 'Critical', value: 12, color: '#f05252' },
  { name: 'High', value: 28, color: '#f59e0b' },
  { name: 'Medium', value: 35, color: '#38bdf8' },
  { name: 'Low', value: 25, color: '#64748b' }
];

const alerts = [
  {
    title: 'Multiple failed authentication attempts',
    source: '192.168.1.105',
    severity: 'Critical',
    time: '2 min ago',
    type: 'Authentication'
  },
  {
    title: 'Suspicious outbound network connection',
    source: '10.0.0.24',
    severity: 'High',
    time: '8 min ago',
    type: 'Network'
  },
  {
    title: 'Firewall connection blocked',
    source: '172.16.0.12',
    severity: 'Medium',
    time: '14 min ago',
    type: 'Firewall'
  },
  {
    title: 'Unusual process execution detected',
    source: '10.0.0.18',
    severity: 'High',
    time: '21 min ago',
    type: 'Endpoint'
  }
];

function MetricCard({ title, value, change, icon: Icon, tone, positive }) {
  return (
    <div className="metric-card">
      <div className="metric-top">
        <span>{title}</span>
        <div className={`metric-icon ${tone}`}>
          <Icon size={19} />
        </div>
      </div>

      <div className="metric-value">{value}</div>

      <div className="metric-footer">
        <span className={positive ? 'trend-up' : 'trend-down'}>
          {positive ? <ArrowUpRight size={14} /> : <ArrowDownRight size={14} />}
          {change}
        </span>
        <span>vs previous period</span>
      </div>
    </div>
  );
}

function Overview() {
  return (
    <div className="overview">
      <div className="page-heading">
        <div>
          <div className="eyebrow">SECURITY OVERVIEW</div>
          <h1>Good evening, Analyst</h1>
          <p>Here's what's happening across your security environment.</p>
        </div>

        <div className="live-indicator">
          <span className="status-dot"></span>
          DEMO DATA
        </div>
      </div>

      <div className="metric-grid">
        <MetricCard
          title="Total Events"
          value="50,000"
          change="12.8%"
          icon={Activity}
          tone="cyan"
          positive
        />
        <MetricCard
          title="Active Alerts"
          value="1,284"
          change="8.4%"
          icon={ShieldAlert}
          tone="orange"
          positive
        />
        <MetricCard
          title="Critical Alerts"
          value="24"
          change="3.2%"
          icon={AlertTriangle}
          tone="red"
          positive
        />
        <MetricCard
          title="Blocked Events"
          value="8,816"
          change="6.5%"
          icon={ShieldCheck}
          tone="green"
          positive
        />
      </div>

      <div className="analytics-grid">
        <div className="panel activity-panel">
          <div className="panel-heading">
            <div>
              <h3>Security Event Activity</h3>
              <p>Event volume throughout the day</p>
            </div>
            <button className="panel-menu">
              <MoreHorizontal size={20} />
            </button>
          </div>

          <div className="chart-legend">
            <span><i className="legend-dot cyan-dot"></i> Total events</span>
            <span><i className="legend-dot purple-dot"></i> Threat events</span>
          </div>

          <div className="activity-chart">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={activityData}>
                <defs>
                  <linearGradient id="eventGradient" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#22d3ee" stopOpacity={0.25} />
                    <stop offset="95%" stopColor="#22d3ee" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="threatGradient" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#a78bfa" stopOpacity={0.2} />
                    <stop offset="95%" stopColor="#a78bfa" stopOpacity={0} />
                  </linearGradient>
                </defs>

                <CartesianGrid stroke="#253247" strokeDasharray="3 3" />
                <XAxis dataKey="time" stroke="#718096" tickLine={false} axisLine={false} />
                <YAxis stroke="#718096" tickLine={false} axisLine={false} />
                <Tooltip
                  contentStyle={{
                    background: '#111c2d',
                    border: '1px solid #29384d',
                    borderRadius: '8px',
                    color: '#fff'
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="events"
                  stroke="#22d3ee"
                  strokeWidth={2}
                  fill="url(#eventGradient)"
                />
                <Area
                  type="monotone"
                  dataKey="threats"
                  stroke="#a78bfa"
                  strokeWidth={2}
                  fill="url(#threatGradient)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="panel severity-panel">
          <div className="panel-heading">
            <div>
              <h3>Alert Severity</h3>
              <p>Distribution by severity level</p>
            </div>
          </div>

          <div className="severity-chart">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={severityData}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={65}
                  outerRadius={90}
                  paddingAngle={4}
                  stroke="none"
                >
                  {severityData.map((item) => (
                    <Cell key={item.name} fill={item.color} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    background: '#111c2d',
                    border: '1px solid #29384d',
                    borderRadius: '8px',
                    color: '#fff'
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
            <div className="donut-center">
              <strong>100%</strong>
              <span>Alerts</span>
            </div>
          </div>

          <div className="severity-legend">
            {severityData.map((item) => (
              <div className="severity-row" key={item.name}>
                <span>
                  <i style={{ background: item.color }}></i>
                  {item.name}
                </span>
                <strong>{item.value}%</strong>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="panel alerts-panel">
        <div className="panel-heading">
          <div>
            <h3>Recent Security Alerts</h3>
            <p>Latest detected security events</p>
          </div>
          <button className="view-all">View all alerts <ArrowUpRight size={15} /></button>
        </div>

        <div className="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>ALERT</th>
                <th>SOURCE IP</th>
                <th>TYPE</th>
                <th>SEVERITY</th>
                <th>TIME</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((alert, index) => (
                <tr key={index}>
                  <td className="alert-title">{alert.title}</td>
                  <td className="ip-address">{alert.source}</td>
                  <td>{alert.type}</td>
                  <td>
                    <span className={`severity-badge ${alert.severity.toLowerCase()}`}>
                      {alert.severity}
                    </span>
                  </td>
                  <td className="time-cell"><Clock size={13} /> {alert.time}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="demo-note">
        <Activity size={15} />
        This dashboard currently displays demonstration values. Actual telemetry integration is the next stage.
      </div>
    </div>
  );
}

export default Overview;
