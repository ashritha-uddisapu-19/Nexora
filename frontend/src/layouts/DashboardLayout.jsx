
import {
  Shield, LayoutDashboard, Bell, Siren,
  ChartNoAxesCombined, Database, Network,
  Settings, Search, CircleHelp, Radio, FileText
} from 'lucide-react';
import { NavLink } from 'react-router-dom';

const navigation = [
  { name: 'Overview', path: '/', icon: LayoutDashboard, end: true },
  { name: 'Alerts', path: '/alerts', icon: Bell },
  { name: 'Incidents', path: '/incidents', icon: Siren },
  { name: 'Analytics', path: '/analytics', icon: ChartNoAxesCombined },
  { name: 'Events', path: '/events', icon: Database },
  { name: 'Assets', path: '/assets', icon: Network },
  { name: 'Threat Intelligence', path: '/threat-intelligence', icon: Radio },
  { name: 'Reports', path: '/reports', icon: FileText },
];

export default function DashboardLayout({ children }) {
  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon"><Shield size={23} /></div>
          <div>
            <h2>NEXORA</h2>
            <span>SECURITY OPERATIONS</span>
          </div>
        </div>

        <div className="nav-label">WORKSPACE</div>
        <nav className="navigation">
          {navigation.map(({ name, path, icon: Icon, end }) => (
            <NavLink
              key={path}
              to={path}
              end={end}
              className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}
            >
              <Icon size={18} />
              <span>{name}</span>
            </NavLink>
          ))}
        </nav>

        <div className="nav-label tools-label">SYSTEM</div>
        <NavLink
          to="/settings"
          className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}
        >
          <Settings size={18} />
          <span>Settings</span>
        </NavLink>

        <div className="sidebar-bottom">
          <div className="system-status">
            <span className="status-dot" />
            <div>
              <strong>Local system</strong>
              <small>Flask API integration</small>
            </div>
          </div>
          <div className="version">NEXORA v1.0.0 · LOCAL</div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb">
            <span>Workspace</span>
            <span className="breadcrumb-separator">/</span>
            <strong>Security operations</strong>
          </div>
          <div className="topbar-actions">
            <div className="search-box">
              <Search size={16} />
              <span>Nexora SOC platform</span>
            </div>
            <button className="icon-button" title="Help">
              <CircleHelp size={19} />
            </button>
            <div className="user-avatar">N</div>
          </div>
        </header>
        <section className="page-content">{children}</section>
      </main>
    </div>
  );
}
