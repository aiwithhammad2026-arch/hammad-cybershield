import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router';
import { apiRequest } from '../../api/client';
import { PageHeader } from '../../components/ui/page-header';
import { LoadingSkeleton } from '../../components/ui/loading-skeleton';
import { ErrorState } from '../../components/ui/error-state';
import { EmptyState } from '../../components/ui/empty-state';
import { SeverityBadge } from '../../components/ui/severity-badge';
import { StatusBadge } from '../../components/ui/status-badge';
import { Button } from '../../components/ui/button';
import { projectName, useProjectMap } from './project-map';

type FindingItem = {
  id: string;
  project_id: string;
  severity: string;
  status: string;
  check_id: string;
  category: string;
  endpoint: string;
  first_seen_at: string;
  last_seen_at: string;
};
type FindingList = { items: FindingItem[]; total: number; page: number; page_size: number };

const SEVERITIES = ['', 'critical', 'high', 'medium', 'low', 'info'];
const STATUSES = ['', 'open', 'resolved', 'false_positive', 'accepted_risk'];
const CHECKS = ['', 'TLS-001','TLS-002','TLS-003','HDR-001','HDR-002','HDR-003','HDR-004','HDR-005','CKE-001','CKE-002','CKE-003','INF-001','INF-002'];
const SORTS = [
  { value: '-severity', label: 'Most severe first' },
  { value: 'severity', label: 'Least severe first' },
  { value: '-last_seen_at', label: 'Last seen (newest)' },
  { value: 'last_seen_at', label: 'Last seen (oldest)' },
  { value: '-first_seen_at', label: 'First seen (newest)' },
  { value: 'first_seen_at', label: 'First seen (oldest)' },
];

export function VulnerabilitiesPage() {
  const [projectId, setProjectId] = useState('');
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [checkId, setCheckId] = useState('');
  const [sort, setSort] = useState('-severity');
  const [page, setPage] = useState(1);
  const pageSize = 20;

  const projectsQuery = useProjectMap();

  const query = useQuery({
    queryKey: ['findings', { projectId, severity, status, checkId, sort, page, pageSize }],
    queryFn: () => {
      const params = new URLSearchParams();
      if (projectId) params.set('project_id', projectId);
      if (severity) params.set('severity', severity);
      if (status) params.set('status', status);
      if (checkId) params.set('check_id', checkId);
      params.set('sort', sort);
      params.set('page', String(page));
      params.set('page_size', String(pageSize));
      return apiRequest<FindingList>(`/api/v1/findings?${params.toString()}`);
    },
  });

  const items = query.data?.items ?? [];
  const total = query.data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const projectOptions = Array.from(projectsQuery.data?.entries() ?? []);

  function resetPage() { setPage(1); }

  return (
    <div>
      <PageHeader title="Vulnerabilities" description="Findings across your verified projects." />

      <div className="mb-4 grid gap-3 rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-4 md:grid-cols-3 xl:grid-cols-6">
        <label className="block text-sm">
          <span className="mb-1 block text-[var(--text-muted)]">Project</span>
          <select className="input-base" value={projectId} onChange={(e) => { setProjectId(e.target.value); resetPage(); }} aria-label="Project filter">
            <option value="">All projects</option>
            {projectOptions.map(([id, name]) => <option key={id} value={id}>{name}</option>)}
          </select>
        </label>
        <label className="block text-sm">
          <span className="mb-1 block text-[var(--text-muted)]">Severity</span>
          <select className="input-base" value={severity} onChange={(e) => { setSeverity(e.target.value); resetPage(); }} aria-label="Severity filter">
            {SEVERITIES.map((s) => <option key={s} value={s}>{s || 'All severities'}</option>)}
          </select>
        </label>
        <label className="block text-sm">
          <span className="mb-1 block text-[var(--text-muted)]">Status</span>
          <select className="input-base" value={status} onChange={(e) => { setStatus(e.target.value); resetPage(); }} aria-label="Status filter">
            {STATUSES.map((s) => <option key={s} value={s}>{s ? s.replace('_', ' ') : 'All statuses'}</option>)}
          </select>
        </label>
        <label className="block text-sm">
          <span className="mb-1 block text-[var(--text-muted)]">Check</span>
          <select className="input-base" value={checkId} onChange={(e) => { setCheckId(e.target.value); resetPage(); }} aria-label="Check filter">
            {CHECKS.map((c) => <option key={c} value={c}>{c || 'All checks'}</option>)}
          </select>
        </label>
        <label className="block text-sm">
          <span className="mb-1 block text-[var(--text-muted)]">Sort</span>
          <select className="input-base" value={sort} onChange={(e) => { setSort(e.target.value); resetPage(); }} aria-label="Sort">
            {SORTS.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
          </select>
        </label>
        <div className="flex items-end">
          <Button variant="secondary" onClick={() => { setProjectId(''); setSeverity(''); setStatus(''); setCheckId(''); setSort('-severity'); setPage(1); }}>Clear filters</Button>
        </div>
      </div>

      {query.isLoading && <LoadingSkeleton lines={6} />}
      {query.isError && <ErrorState message="Could not load findings." onRetry={() => void query.refetch()} />}
      {!query.isLoading && !query.isError && items.length === 0 && (
        <EmptyState title="No findings" description="No findings match the current filters." />
      )}
      {!query.isLoading && !query.isError && items.length > 0 && (
        <div className="space-y-3">
          {items.map((f) => (
            <Link key={f.id} to={`/vulnerabilities/${f.id}`} className="block min-w-0 rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-4 hover:bg-[var(--surface-muted)]">
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <SeverityBadge severity={f.severity} />
                <StatusBadge status={f.status} />
                <span className="text-sm font-medium">{f.check_id}</span>
                <span className="text-xs text-[var(--text-muted)]">{f.category}</span>
              </div>
              <p className="mt-2 text-sm break-words [overflow-wrap:anywhere]">{projectName(projectsQuery.data, f.project_id)}</p>
              <p className="mt-1 text-sm text-[var(--text-muted)] break-words [overflow-wrap:anywhere]">{f.endpoint}</p>
              <p className="mt-2 text-xs text-[var(--text-muted)]">Last seen: {f.last_seen_at.replace('T', ' ').slice(0, 19)}</p>
            </Link>
          ))}

          <div className="flex items-center justify-between gap-3 pt-2">
            <p className="text-sm text-[var(--text-muted)]">Page {page} of {totalPages} ({total} total)</p>
            <div className="flex gap-2">
              <Button variant="secondary" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>Previous</Button>
              <Button variant="secondary" disabled={page >= totalPages} onClick={() => setPage((p) => Math.min(totalPages, p + 1))}>Next</Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
