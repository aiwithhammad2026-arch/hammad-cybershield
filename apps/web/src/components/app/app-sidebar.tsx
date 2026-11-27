import { NavLink } from 'react-router';
import {
  Bell,
  Bot,
  FileText,
  FolderKanban,
  History,
  LayoutDashboard,
  ScanSearch,
  Settings,
  ShieldAlert,
} from 'lucide-react';
import { Button } from '../ui/button';

const navItems = [
  { to: '/dashboard', label: 'Overview', icon: LayoutDashboard },
  { to: '/scanner', label: 'Website Scanner', icon: ScanSearch },
  { to: '/scans', label: 'Scan History', icon: History },
  { to: '/vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlert },
  { to: '/projects', label: 'Projects', icon: FolderKanban },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/ai-assistant', label: 'AI Assistant', icon: Bot },
  { to: '/notifications', label: 'Notifications', icon: Bell },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export function AppSidebar({
  collapsed,
  onToggleCollapsed,
}: {
  collapsed: boolean;
  onToggleCollapsed: () => void;
}) {
  return (
    <aside
      className="flex h-full flex-col border-r border-[var(--border)] bg-[var(--bg-secondary)]"
      style={{ width: collapsed ? 'var(--sidebar-collapsed-width)' : 'var(--sidebar-width)' }}
    >
      <div className="flex min-h-14 items-center justify-between border-b border-[var(--border)] px-3">
        <span className="truncate text-sm font-semibold text-[var(--accent)]">
          {collapsed ? 'CS' : 'Hammad CyberShield'}
        </span>
        <Button
          variant="ghost"
          className="hidden min-h-10 px-2 lg:inline-flex"
          onClick={onToggleCollapsed}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? '»' : '«'}
        </Button>
      </div>
      <nav className="flex-1 space-y-1 p-2" aria-label="Main navigation">
        {navItems.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              className={({ isActive }) =>
                `flex min-h-10 items-center gap-3 rounded-[6px] px-3 text-sm transition-colors ${
                  isActive
                    ? 'bg-[var(--surface)] text-[var(--accent)]'
                    : 'text-[var(--text-muted)] hover:bg-[var(--surface)] hover:text-[var(--text)]'
                }`
              }
            >
              <Icon size={18} aria-hidden="true" />
              {!collapsed && <span>{item.label}</span>}
            </NavLink>
          );
        })}
      </nav>
    </aside>
  );
}
