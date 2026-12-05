import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router';
import { apiRequest } from '../../api/client';
import { PageHeader } from '../../components/ui/page-header';
import { StatCard } from '../../components/ui/stat-card';
import { LoadingSkeleton } from '../../components/ui/loading-skeleton';
import { ErrorState } from '../../components/ui/error-state';
import { EmptyState } from '../../components/ui/empty-state';
import { StatusBadge } from '../../components/ui/status-badge';

type DashboardSummary = {
  totals: { projects: number; scans: number; findings: number };
  open_critical: number;
  open_high: number;
  resolved: number;
  severity: { critical: number; high: number; medium: number; low: number; info: number };
  recent_scans: { id: string; project_id: string; project_name: string; status: string; created_at: string; finished_at: string | null; findings_count: number }[];
  projects: { id: string; name: string; domain: string; open_findings: number; last_scan_status: string | null; last_scan_at: string | null }[];
  events: { type: string; at: string; message: string; project_id: string | null; finding_id: string | null; scan_id: string | null }[];
  trend: { scan_id: string; project_id: string; project_name: string; finished_at: string; findings_seen: number }[];
};

function SeverityBar({ label, value, max }: { label: string; value: number; max: number }) {
  const pct = max > 0 ? (value / max) * 100 : 0;
  return (
    <div className="grid grid-cols-[72px_1fr_40px] items-center gap-3 text-sm">
      <span className="text-[var(--text-muted)]">{label}</span>
      <div className="h-2 rounded-full bg-[var(--bg-secondary)]" aria-hidden="true">
        <div className="h-2 rounded-full bg-[var(--accent)]" style={{ width: `${pct}%` }} />
      </div>
      <span className="text-right font-medium">{value}</span>
    </div>
  );
}


const STATUS_LABELS: Record<string, string> = {
  open: 'Open',
  resolved: 'Resolved',
  false_positive: 'False positive',
  accepted_risk: 'Accepted risk',
};

function statusLabel(status: string): string {
  return STATUS_LABELS[status] ?? status.replaceAll('_', ' ');
}

function eventTypeLabel(type: string): string {
  if (type === 'finding_status_change') return 'Status changed';
  if (type === 'scan_completed') return 'Scan completed';
  return type.replaceAll('_', ' ');
}

function eventMessage(e: { type: string; message: string }): string {
  if (e.type === 'finding_status_change') {
    const m = e.message.match(/\(([^)]+)\)/);
    const detail = m?.[1] ?? '';
    const parts = detail.split('->');
    if (parts.length === 2) {
      return `Status changed: ${statusLabel(parts[0].trim())} \u2192 ${statusLabel(parts[1].trim())}`;
    }
    return 'Status changed';
  }
  if (e.type === 'scan_completed') return e.message || 'Scan completed';
  return e.message;
}
function TrendChart({ points }: { points: DashboardSummary['trend'] }) {
  if (points.length === 0) {
    return (
      <EmptyState
        title="No trend data yet"
        description="Create a project and start a scan to see findings over time."
      />
    );
  }
  const max = Math.max(1, ...points.map((p) => p.findings_seen));
  const width = 560;
  const height = 180;
  const padX = 28;
  const padY = 20;
  const innerW = width - padX * 2;
  const innerH = height - padY * 2;
  const barGap = 6;
  const barW = Math.max(8, (innerW - barGap * (points.length - 1)) / points.length);

  return (
    <div className="min-w-0">
      <div className="overflow-x-auto">
        <svg viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Bar chart showing findings seen per completed scan" className="min-w-[320px] w-full max-w-full">
          <line x1={padX} y1={height - padY} x2={width - padX} y2={height - padY} stroke="currentColor" opacity="0.2" />
          <line x1={padX} y1={padY} x2={padX} y2={height - padY} stroke="currentColor" opacity="0.2" />
          {points.map((p, i) => {
            const h = (p.findings_seen / max) * innerH;
            const x = padX + i * (barW + barGap);
            const y = height - padY - h;
            return (
              <g key={p.scan_id}>
                <rect x={x} y={y} width={barW} height={Math.max(1, h)} rx="3" fill="var(--accent)" opacity="0.85">
                  <title>{`${p.project_name}: ${p.findings_seen} findings (${p.finished_at.replace('T', ' ').slice(0, 19)})`}</title>
                </rect>
                <text x={x + barW / 2} y={height - 4} textAnchor="middle" fontSize="9" fill="currentColor" opacity="0.7">{i + 1}</text>
              </g>
            );
          })}
          <text x={padX - 6} y={padY + 4} textAnchor="end" fontSize="9" fill="currentColor" opacity="0.7">{max}</text>
          <text x={padX - 6} y={height - padY} textAnchor="end" fontSize="9" fill="currentColor" opacity="0.7">0</text>
        </svg>
      </div>
      <p className="mt-2 text-xs text-[var(--text-muted)]">Each bar = a completed scan (oldest to newest, last 14). Hover/tap a bar for details.</p>
      <details className="mt-3">
        <summary className="cursor-pointer text-sm text-[var(--accent)]">View trend as table</summary>
        <div className="mt-2 overflow-x-auto">
          <table className="w-full min-w-[420px] text-left text-sm">
            <thead>
              <tr className="border-b border-[var(--border)] text-[var(--text-muted)]">
                <th className="py-2 pr-3 font-medium">#</th>
                <th className="py-2 pr-3 font-medium">Project</th>
                <th className="py-2 pr-3 font-medium">Finished</th>
                <th className="py-2 font-medium">Findings seen</th>
              </tr>
            </thead>
            <tbody>
              {points.map((p, i) => (
                <tr key={p.scan_id} className="border-b border-[var(--border)]">
                  <td className="py-2 pr-3">{i + 1}</td>
                  <td className="py-2 pr-3 break-words [overflow-wrap:anywhere]">{p.project_name}</td>
                  <td className="py-2 pr-3">{p.finished_at.replace('T', ' ').slice(0, 19)}</td>
                  <td className="py-2">{p.findings_seen}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}

export function DashboardPage() {
  const query = useQuery({
    queryKey: ['dashboard'],
    queryFn: () => apiRequest<DashboardSummary>('/api/v1/dashboard/summary'),
  });

  return (
    <div>
      <PageHeader title="Overview" description="Your security posture at a glance." />
      {query.isLoading && <LoadingSkeleton lines={8} />}
      {query.isError && <ErrorState message="Could not load dashboard." onRetry={() => void query.refetch()} />}
      {query.data && (() => {
        const d = query.data;
        const isEmpty = d.totals.projects === 0 && d.totals.scans === 0 && d.totals.findings === 0 && d.recent_scans.length === 0;
        const severityMax = Math.max(1, d.severity.critical, d.severity.high, d.severity.medium, d.severity.low, d.severity.info);
        return (
          <div className="space-y-6">
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <StatCard label="Projects" value={d.totals.projects} />
              <StatCard label="Scans" value={d.totals.scans} />
              <StatCard label="Open findings" value={d.totals.findings} />
              <StatCard label="Resolved" value={d.resolved} />
            </div>

            {isEmpty ? (
              <EmptyState
                title="No data yet"
                description="Create a project, verify ownership, then start a scan to see your dashboard."
                action={<Link to="/projects" className="inline-flex min-h-10 items-center justify-center rounded-[6px] bg-[var(--accent)] px-4 py-2 text-sm font-medium text-[var(--on-accent)] hover:bg-[var(--accent-hover)]">Go to projects</Link>}
              />
            ) : null}

            <div className="grid min-w-0 gap-4 xl:grid-cols-2">
              <section className="min-w-0 rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-5">
                <h2 className="text-base font-semibold">Open findings by severity</h2>
                <p className="mt-1 text-sm text-[var(--text-muted)]">Open critical: {d.open_critical} · Open high: {d.open_high}</p>
                <div className="mt-4 space-y-3">
                  <SeverityBar label="Critical" value={d.severity.critical} max={severityMax} />
                  <SeverityBar label="High" value={d.severity.high} max={severityMax} />
                  <SeverityBar label="Medium" value={d.severity.medium} max={severityMax} />
                  <SeverityBar label="Low" value={d.severity.low} max={severityMax} />
                  <SeverityBar label="Info" value={d.severity.info} max={severityMax} />
                </div>
              </section>

              <section className="min-w-0 rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-5">
                <h2 className="text-base font-semibold">Trend (findings seen per scan)</h2>
                <p className="mt-1 text-sm text-[var(--text-muted)]">Last 14 completed scans.</p>
                <div className="mt-4">
                  <TrendChart points={d.trend} />
                </div>
              </section>
            </div>

            <div className="grid min-w-0 gap-4 xl:grid-cols-2">
              <section className="min-w-0 rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-5">
                <h2 className="text-base font-semibold">Recent scans</h2>
                {d.recent_scans.length === 0 ? (
                  <p className="mt-3 text-sm text-[var(--text-muted)]">No scans yet.</p>
                ) : (
                  <ul className="mt-3 space-y-3">
                    {d.recent_scans.map((s) => (
                      <li key={s.id} className="min-w-0 rounded-[8px] border border-[var(--border)] p-3">
                        <div className="flex flex-wrap items-center gap-2">
                          <StatusBadge status={s.status} />
                          <Link to={`/scans/${s.id}`} className="min-w-0 break-words text-sm font-medium text-[var(--accent)] hover:underline [overflow-wrap:anywhere]">{s.project_name} · {s.created_at.replace('T', ' ').slice(0, 19)}</Link>
                        </div>
                        <p className="mt-1 break-words text-sm [overflow-wrap:anywhere]">{s.project_name}</p>
                        <p className="mt-1 text-xs text-[var(--text-muted)]">{s.created_at.replace('T', ' ').slice(0, 19)} · {s.findings_count} findings seen</p>
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              <section className="min-w-0 rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-5">
                <h2 className="text-base font-semibold">Projects</h2>
                {d.projects.length === 0 ? (
                  <p className="mt-3 text-sm text-[var(--text-muted)]">No projects yet.</p>
                ) : (
                  <ul className="mt-3 space-y-3">
                    {d.projects.map((p) => (
                      <li key={p.id} className="min-w-0 rounded-[8px] border border-[var(--border)] p-3">
                        <Link to={`/projects/${p.id}`} className="text-sm font-medium text-[var(--accent)] hover:underline break-words [overflow-wrap:anywhere]">{p.name}</Link>
                        <p className="mt-1 break-words text-xs text-[var(--text-muted)] [overflow-wrap:anywhere]">{p.domain}</p>
                        <p className="mt-1 text-xs text-[var(--text-muted)]">Open findings: {p.open_findings}{p.last_scan_status ? ` · Last scan: ${p.last_scan_status}` : ''}{p.last_scan_at ? ` (${p.last_scan_at.replace('T', ' ').slice(0, 19)})` : ''}</p>
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            </div>

            <section className="min-w-0 rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-5">
              <h2 className="text-base font-semibold">Recent events</h2>
              {d.events.length === 0 ? (
                <p className="mt-3 text-sm text-[var(--text-muted)]">No recent events yet.</p>
              ) : (
                <ul className="mt-3 space-y-3">
                  {d.events.map((e, idx) => {
                    const href = e.finding_id ? `/vulnerabilities/${e.finding_id}` : e.scan_id ? `/scans/${e.scan_id}` : null;
                    return (
                      <li key={`${e.type}-${e.at}-${idx}`} className="min-w-0 rounded-[8px] border border-[var(--border)] p-3 text-sm">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="rounded-[6px] border border-[var(--border-control)] px-2 py-0.5 text-xs text-[var(--text-muted)]">{eventTypeLabel(e.type)}</span>
                          <span className="text-xs text-[var(--text-muted)]">{e.at.replace('T', ' ').slice(0, 19)}</span>
                        </div>
                        <p className="mt-1 break-words [overflow-wrap:anywhere]">{eventMessage(e)}</p>
                        {href ? <Link to={href} className="mt-1 inline-block text-xs text-[var(--accent)] hover:underline">Open {e.finding_id ? 'finding' : 'scan'}</Link> : null}
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>
          </div>
        );
      })()}
    </div>
  );
}
