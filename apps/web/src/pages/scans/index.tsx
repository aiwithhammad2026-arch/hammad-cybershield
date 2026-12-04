import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router';
import { isApiError } from '../../api/client';
import { listProjects } from '../../api/projects';
import { listScans, type ScanResponse } from '../../api/scans';
import { Button } from '../../components/ui/button';
import { EmptyState } from '../../components/ui/empty-state';
import { ErrorState } from '../../components/ui/error-state';
import { LoadingSkeleton } from '../../components/ui/loading-skeleton';
import { PageHeader } from '../../components/ui/page-header';
import { StatusBadge } from '../../components/ui/status-badge';

const PAGE_SIZE = 20;
const STATUSES = ['', 'queued', 'running', 'completed', 'failed', 'cancelled'] as const;

export function ScansPage() {
  const [page, setPage] = useState(1);
  const [status, setStatus] = useState('');
  const [projectId, setProjectId] = useState('');
  const [sort, setSort] = useState('-created_at');

  const projectsQuery = useQuery({
    queryKey: ['projects', 'scan-filters'],
    queryFn: () => listProjects({ page: 1, page_size: 100, sort: 'name' }),
  });

  const scansQuery = useQuery({
    queryKey: ['scans', { page, status, projectId, sort }],
    queryFn: () =>
      listScans({
        page,
        page_size: PAGE_SIZE,
        sort,
        status: status || undefined,
        project_id: projectId || undefined,
      }),
  });

  const projects = projectsQuery.data?.items ?? [];
  const projectNameById = new Map(projects.map((p) => [p.id, p.name]));
  const items = scansQuery.data?.items ?? [];
  const total = scansQuery.data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="space-y-6">
      <PageHeader title="Scan History" description="Past scans across your projects." />

      <section aria-labelledby="scan-filters-heading" className="rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-4">
        <h2 id="scan-filters-heading" className="text-sm font-semibold">Filters</h2>
        <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <label className="flex flex-col gap-1 text-sm">
            <span className="font-medium">Status</span>
            <select
              className="min-h-10 rounded-[6px] border border-[var(--border-control)] bg-[var(--surface)] px-3 py-2"
              value={status}
              onChange={(e) => { setStatus(e.target.value); setPage(1); }}
            >
              {STATUSES.map((s) => <option key={s || 'all'} value={s}>{s || 'All statuses'}</option>)}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-sm">
            <span className="font-medium">Project</span>
            <select
              className="min-h-10 rounded-[6px] border border-[var(--border-control)] bg-[var(--surface)] px-3 py-2"
              value={projectId}
              onChange={(e) => { setProjectId(e.target.value); setPage(1); }}
            >
              <option value="">All projects</option>
              {projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-sm">
            <span className="font-medium">Sort</span>
            <select
              className="min-h-10 rounded-[6px] border border-[var(--border-control)] bg-[var(--surface)] px-3 py-2"
              value={sort}
              onChange={(e) => { setSort(e.target.value); setPage(1); }}
            >
              <option value="-created_at">Newest first</option>
              <option value="created_at">Oldest first</option>
              <option value="status">Status A-Z</option>
              <option value="-status">Status Z-A</option>
            </select>
          </label>
        </div>
      </section>

      {scansQuery.isLoading && <LoadingSkeleton lines={5} />}
      {scansQuery.isError && (
        <ErrorState
          message={isApiError(scansQuery.error) ? scansQuery.error.message : 'Could not load scans.'}
          onRetry={() => void scansQuery.refetch()}
        />
      )}
      {!scansQuery.isLoading && !scansQuery.isError && items.length === 0 && (
        <EmptyState
          title="No scans found"
          description={status || projectId ? 'Try changing filters.' : 'Start a scan from the scanner page to see results here.'}
          action={!status && !projectId ? <Link className="underline" to="/scanner">Go to scanner</Link> : undefined}
        />
      )}

      {items.length > 0 && (
        <div className="space-y-3">
          <div className="overflow-x-auto rounded-[10px] border border-[var(--border)]">
            <table className="w-full text-left text-sm">
              <thead className="bg-[var(--bg-secondary)] text-[var(--text-muted)]">
                <tr>
                  <th className="p-3">Scan</th>
                  <th className="p-3">Project</th>
                  <th className="p-3">Path</th>
                  <th className="p-3">Status</th>
                  <th className="p-3">Created</th>
                </tr>
              </thead>
              <tbody>
                {items.map((s: ScanResponse) => (
                  <tr key={s.id} className="border-t border-[var(--border)] align-top">
                    <td className="p-3"><Link className="underline font-mono text-xs break-all" to={`/scans/${s.id}`}>{s.id}</Link></td>
                    <td className="p-3 break-all">{projectNameById.get(s.project_id) ?? s.project_id}</td>
                    <td className="p-3 break-all font-mono text-xs">{s.path}</td>
                    <td className="p-3"><StatusBadge status={s.status} /></td>
                    <td className="p-3 whitespace-nowrap">{s.created_at?.slice(0, 19).replace('T', ' ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between gap-3 text-sm">
            <div className="text-[var(--text-muted)]">Page {page} of {totalPages} ({total} total)</div>
            <div className="flex gap-2">
              <Button type="button" variant="secondary" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>Previous</Button>
              <Button type="button" variant="secondary" disabled={page >= totalPages} onClick={() => setPage((p) => Math.min(totalPages, p + 1))}>Next</Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
