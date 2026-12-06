import { useMemo, useState } from 'react';
import { useMutation, useQueries, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router';
import { isApiError } from '../../api/client';
import { listProjects } from '../../api/projects';
import { deleteReport, listReports, reportDownloadUrl, type ReportResponse } from '../../api/reports';
import { getScan } from '../../api/scans';
import { Button } from '../../components/ui/button';
import { ConfirmDialog } from '../../components/ui/confirm-dialog';
import { EmptyState } from '../../components/ui/empty-state';
import { ErrorState } from '../../components/ui/error-state';
import { LoadingSkeleton } from '../../components/ui/loading-skeleton';
import { PageHeader } from '../../components/ui/page-header';

const PAGE_SIZE = 20;

function formatDate(value: string | undefined): string {
  if (!value) return '-';
  return value.slice(0, 19).replace('T', ' ');
}

export function ReportsPage() {
  const [page, setPage] = useState(1);
  const [pendingDelete, setPendingDelete] = useState<ReportResponse | null>(null);
  const qc = useQueryClient();

  const reportsQuery = useQuery({
    queryKey: ['reports', { page }],
    queryFn: () => listReports({ page, page_size: PAGE_SIZE }),
  });

  const items = useMemo(() => reportsQuery.data?.items ?? [], [reportsQuery.data?.items]);
  const total = reportsQuery.data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  const scanIds = useMemo(() => Array.from(new Set(items.map((r) => r.scan_id))), [items]);
  const scanQueries = useQueries({
    queries: scanIds.map((scanId) => ({
      queryKey: ['scan', scanId],
      queryFn: () => getScan(scanId),
      enabled: scanIds.length > 0,
      staleTime: 60_000,
    })),
  });
  const scanById = new Map<string, { project_id?: string }>();
  scanQueries.forEach((q, i) => {
    const id = scanIds[i];
    if (id && q.data) scanById.set(id, { project_id: q.data.project_id });
  });

  const projectsQuery = useQuery({
    queryKey: ['projects', 'reports-name-map'],
    queryFn: () => listProjects({ page: 1, page_size: 100, sort: 'name' }),
    staleTime: 60_000,
  });
  const projectNameById = new Map((projectsQuery.data?.items ?? []).map((p) => [p.id, p.name]));

  const deleteMutation = useMutation({
    mutationFn: (reportId: string) => deleteReport(reportId),
    onSuccess: async () => {
      setPendingDelete(null);
      if (items.length === 1 && page > 1) setPage((p) => p - 1);
      await qc.invalidateQueries({ queryKey: ['reports'] });
    },
  });

  return (
    <div className="space-y-6">
      <PageHeader title="Reports" description="Generated scan report PDFs." />

      {reportsQuery.isLoading && <LoadingSkeleton lines={5} />}
      {reportsQuery.isError && (
        <ErrorState
          message={isApiError(reportsQuery.error) ? reportsQuery.error.message : 'Could not load reports.'}
          onRetry={() => void reportsQuery.refetch()}
        />
      )}
      {!reportsQuery.isLoading && !reportsQuery.isError && items.length === 0 && (
        <EmptyState
          title="No reports yet"
          description="Generate a report from a completed scan to download a PDF summary."
          action={<Link className="underline" to="/scans">Go to scans</Link>}
        />
      )}

      {items.length > 0 && (
        <div className="space-y-3">
          <div className="overflow-x-auto rounded-[10px] border border-[var(--border)]">
            <table className="w-full text-left text-sm">
              <thead className="bg-[var(--bg-secondary)] text-[var(--text-muted)]">
                <tr>
                  <th className="p-3">Date</th>
                  <th className="p-3">Project</th>
                  <th className="p-3">File name</th>
                  <th className="p-3">Scan</th>
                  <th className="p-3">Actions</th>
                </tr>
              </thead>
              <tbody>
                {items.map((r) => {
                  const scan = scanById.get(r.scan_id);
                  const projectName = scan?.project_id ? projectNameById.get(scan.project_id) : undefined;
                  return (
                    <tr key={r.id} className="border-t border-[var(--border)] align-top">
                      <td className="p-3 whitespace-nowrap">{formatDate(r.created_at)}</td>
                      <td className="p-3 break-words">
                        {scan?.project_id ? (
                          <Link className="underline" to={`/projects/${scan.project_id}`}>
                            {projectName ?? 'Project'}
                          </Link>
                        ) : (
                          <span className="text-[var(--text-muted)]">—</span>
                        )}
                      </td>
                      <td className="p-3 break-all font-mono text-xs">{r.file_name}</td>
                      <td className="p-3 break-all font-mono text-xs">
                        <Link className="underline" to={`/scans/${r.scan_id}`}>{r.scan_id}</Link>
                      </td>
                      <td className="p-3">
                        <div className="flex flex-wrap gap-2">
                          <a
                            className="inline-flex min-h-10 items-center justify-center rounded-[6px] border border-[var(--border-control)] px-3 py-2 text-sm font-medium text-[var(--text)] hover:bg-[var(--surface-raised)]"
                            href={reportDownloadUrl(r.id)}
                          >
                            Download
                          </a>
                          <Button type="button" variant="danger" onClick={() => setPendingDelete(r)}>
                            Delete
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {isApiError(deleteMutation.error) && (
            <div className="text-sm text-[var(--critical)]" role="alert">
              {deleteMutation.error.message || 'Could not delete report.'}
            </div>
          )}

          <div className="flex items-center justify-between gap-3 text-sm">
            <div className="text-[var(--text-muted)]">Page {page} of {totalPages} ({total} total)</div>
            <div className="flex gap-2">
              <Button type="button" variant="secondary" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>Previous</Button>
              <Button type="button" variant="secondary" disabled={page >= totalPages} onClick={() => setPage((p) => Math.min(totalPages, p + 1))}>Next</Button>
            </div>
          </div>
        </div>
      )}

      {pendingDelete && (
        <ConfirmDialog
          title="Delete report?"
          description={`This will permanently delete "${pendingDelete.file_name}". This cannot be undone.`}
          confirmLabel="Delete report"
          pending={deleteMutation.isPending}
          onConfirm={() => deleteMutation.mutate(pendingDelete.id)}
          onCancel={() => { if (!deleteMutation.isPending) setPendingDelete(null); }}
        />
      )}
    </div>
  );
}
