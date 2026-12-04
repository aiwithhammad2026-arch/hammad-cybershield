import { useQuery } from '@tanstack/react-query';
import { Link, useParams } from 'react-router';
import { apiRequest } from '../../api/client';
import { PageHeader } from '../../components/ui/page-header';
import { LoadingSkeleton } from '../../components/ui/loading-skeleton';
import { ErrorState } from '../../components/ui/error-state';
import { EmptyState } from '../../components/ui/empty-state';
import { StatusBadge } from '../../components/ui/status-badge';

type ScanCheck = { check_id: string; outcome: string };
type ScanFinding = {
  id: string;
  check_id: string;
  endpoint: string;
  subject: string;
  category: string;
  severity: string;
  confidence: string;
  status: string;
  evidence: string;
};
type ScanDetail = {
  id: string;
  project_id: string;
  path: string;
  status: string;
  progress: number;
  error_code?: string | null;
  created_at: string;
  started_at?: string | null;
  finished_at?: string | null;
  checks: ScanCheck[];
  findings: ScanFinding[];
};

export function ScanDetailPage() {
  const params = useParams();
  const id = params.id ?? params.scanId ?? '';
  const query = useQuery({
    queryKey: ['scan', id],
    queryFn: () => apiRequest<ScanDetail>(`/api/v1/scans/${id}`),
    enabled: Boolean(id),
  });

  const scan = query.data;

  return (
    <div>
      <PageHeader
        title="Scan detail"
        description={scan ? `Scan ${scan.id} · ${scan.path} · ${scan.status}` : `Scan ${id}`}
        actions={<Link className="text-sm text-[var(--text-muted)] underline" to="/scans">Back to scans</Link>}
      />

      {query.isLoading && <LoadingSkeleton lines={6} />}
      {query.isError && <ErrorState message="Could not load scan." onRetry={() => void query.refetch()} />}
      {!query.isLoading && !query.isError && !scan && <EmptyState title="Scan not found" description="This scan could not be loaded." />}

      {scan && (
        <div className="space-y-6">
          <div className="rounded-[10px] border border-[var(--border)] p-4 text-sm">
            <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
              <div><div className="text-[var(--text-muted)]">Status</div><div><StatusBadge status={scan.status} /></div></div>
              <div><div className="text-[var(--text-muted)]">Progress</div><div>{scan.progress}%</div></div>
              <div><div className="text-[var(--text-muted)]">Project</div><div className="break-all">{scan.project_id}</div></div>
              <div><div className="text-[var(--text-muted)]">Path</div><div className="break-all">{scan.path}</div></div>
            </div>
            {scan.error_code ? <div className="mt-3 text-[var(--danger)]">Error: {scan.error_code}</div> : null}
          </div>

          <section>
            <h2 className="mb-2 text-base font-semibold">Checks</h2>
            {(scan.checks ?? []).length === 0 ? (
              <EmptyState title="No checks yet" description="Checks will appear when the scan runs." />
            ) : (
              <div className="overflow-x-auto rounded-[10px] border border-[var(--border)]">
                <table className="w-full text-left text-sm">
                  <thead className="bg-[var(--bg-secondary)] text-[var(--text-muted)]">
                    <tr><th className="p-3">Check</th><th className="p-3">Outcome</th></tr>
                  </thead>
                  <tbody>
                    {(scan.checks ?? []).map((c) => (
                      <tr key={c.check_id} className="border-t border-[var(--border)]">
                        <td className="p-3 font-mono text-xs">{c.check_id}</td>
                        <td className="p-3"><StatusBadge status={c.outcome} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section>
            <h2 className="mb-2 text-base font-semibold">Findings</h2>
            {(scan.findings ?? []).length === 0 ? (
              <EmptyState title="No findings" description="No findings were recorded for this scan." />
            ) : (
              <div className="space-y-3">
                {(scan.findings ?? []).map((f) => (
                  <div key={f.id} className="rounded-[10px] border border-[var(--border)] p-4 text-sm">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs">{f.check_id}</span>
                      <StatusBadge status={f.severity} />
                      <StatusBadge status={f.status} />
                      <span className="text-[var(--text-muted)]">{f.category}</span>
                    </div>
                    <div className="mt-2 text-[var(--text-muted)] break-all">{f.endpoint}{f.subject ? ` · ${f.subject}` : ''}</div>
                    <pre className="mt-2 whitespace-pre-wrap break-words rounded bg-[var(--bg-secondary)] p-2 text-xs">{f.evidence}</pre>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
