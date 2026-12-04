import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useParams } from 'react-router';
import { isApiError } from '../../api/client';
import { cancelScan, getScan, type ScanDetailResponse } from '../../api/scans';
import { Button } from '../../components/ui/button';
import { EmptyState } from '../../components/ui/empty-state';
import { ErrorState } from '../../components/ui/error-state';
import { LoadingSkeleton } from '../../components/ui/loading-skeleton';
import { PageHeader } from '../../components/ui/page-header';
import { StatusBadge } from '../../components/ui/status-badge';

type CheckMeta = { title: string; severity: string; category: string; fix: string };

const CHECK_META: Record<string, CheckMeta> = {
  'TLS-001': { title: 'Certificate invalid or expired', severity: 'high', category: 'tls', fix: 'Install a valid certificate from a trusted CA and ensure the full chain is served. Renew expired certificates immediately.' },
  'TLS-002': { title: 'Certificate expires within 30 days', severity: 'medium', category: 'tls', fix: 'Renew the TLS certificate before it expires and automate renewal where possible.' },
  'TLS-003': { title: 'HTTP does not redirect to HTTPS', severity: 'medium', category: 'tls', fix: 'Configure HTTP (port 80) to redirect to HTTPS with a 301/308 redirect to the same host and path.' },
  'HDR-001': { title: 'HSTS missing', severity: 'medium', category: 'headers', fix: 'Add a Strict-Transport-Security header with a strong max-age (e.g. max-age=31536000; includeSubDomains) after confirming HTTPS works everywhere.' },
  'HDR-002': { title: 'Content-Security-Policy missing', severity: 'medium', category: 'headers', fix: 'Add an enforcing Content-Security-Policy header tailored to your site. Start with a restrictive policy and relax only what is needed.' },
  'HDR-003': { title: 'No clickjacking protection', severity: 'low', category: 'headers', fix: 'Set X-Frame-Options to DENY or SAMEORIGIN, or use CSP frame-ancestors.' },
  'HDR-004': { title: 'X-Content-Type-Options missing', severity: 'low', category: 'headers', fix: 'Add the header: X-Content-Type-Options: nosniff.' },
  'HDR-005': { title: 'Referrer-Policy missing', severity: 'info', category: 'headers', fix: 'Add a Referrer-Policy header (e.g. strict-origin-when-cross-origin or no-referrer) appropriate for your application.' },
  'CKE-001': { title: 'Cookie missing Secure', severity: 'medium', category: 'cookies', fix: 'Set the Secure flag on cookies so they are only sent over HTTPS.' },
  'CKE-002': { title: 'Likely session cookie missing HttpOnly', severity: 'medium', category: 'cookies', fix: 'Set the HttpOnly flag on session cookies to reduce exposure to client-side script access.' },
  'CKE-003': { title: 'Cookie missing SameSite', severity: 'low', category: 'cookies', fix: 'Set an explicit SameSite attribute (Lax, Strict, or None with Secure) on cookies.' },
  'INF-001': { title: 'Server version disclosed', severity: 'info', category: 'disclosure', fix: 'Configure the server/framework to remove or generalize Server and X-Powered-By version numbers.' },
  'INF-002': { title: 'security.txt not found', severity: 'info', category: 'disclosure', fix: 'Publish a /.well-known/security.txt file with at least a Contact line per RFC 9116.' },
};

const CHECK_ORDER = Object.keys(CHECK_META);

function outcomeReason(outcome: string, scan: ScanDetailResponse): string {
  if (outcome === 'passed') return '—';
  if (outcome === 'failed') return 'Issue detected.';
  if (outcome === 'skipped') return scan.error_code ? `Skipped (${scan.error_code}).` : 'Skipped (prerequisite not met or check not applicable).';
  if (outcome === 'error') return scan.error_code ? `Error (${scan.error_code}).` : 'Check could not be completed.';
  return outcome;
}

function severityCounts(findings: ScanDetailResponse['findings'] | undefined) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings ?? []) {
    const k = f.severity as keyof typeof counts;
    if (k in counts) counts[k] += 1;
  }
  return counts;
}

function formatApiError(err: unknown): string {
  if (isApiError(err)) {
    if (err.status === 404) return 'Scan not found.';
    if (err.code === 'DOMAIN_NOT_VERIFIED') return 'Domain is not verified.';
    if (err.code === 'RATE_LIMITED') {
      const s = err.retryAfter;
      return s != null ? `Rate limited. Try again in ${s} seconds.` : 'Rate limited. Try again later.';
    }
    return err.message || 'Request failed.';
  }
  return 'Could not load scan.';
}

export function ScanDetailPage() {
  const params = useParams();
  const id = params.id ?? '';
  const qc = useQueryClient();

  const query = useQuery({
    queryKey: ['scan', id],
    queryFn: () => getScan(id),
    enabled: Boolean(id),
    refetchInterval: (q) => {
      const status = (q.state.data as ScanDetailResponse | undefined)?.status;
      return status === 'queued' || status === 'running' ? 2000 : false;
    },
  });

  const cancelMutation = useMutation({
    mutationFn: () => cancelScan(id),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['scan', id] });
      await qc.invalidateQueries({ queryKey: ['scans'] });
    },
  });

  const scan = query.data;
  const checksById = new Map((scan?.checks ?? []).map((c) => [c.check_id, c.outcome]));
  const counts = severityCounts(scan?.findings);
  const canCancel = scan?.status === 'queued' || scan?.status === 'running';

  return (
    <div className="space-y-6">
      <PageHeader
        title="Scan detail"
        description={scan ? `Scan ${scan.id}` : `Scan ${id}`}
        actions={<Link className="text-sm text-[var(--text-muted)] underline" to="/scans">Back to scans</Link>}
      />

      {query.isLoading && <LoadingSkeleton lines={6} />}
      {query.isError && (
        <ErrorState
          message={formatApiError(query.error)}
          onRetry={() => void query.refetch()}
        />
      )}
      {!query.isLoading && !query.isError && !scan && <EmptyState title="Scan not found" description="This scan could not be loaded." />}

      {scan && (
        <>
          <section aria-labelledby="scan-summary" className="rounded-[10px] border border-[var(--border)] p-4 text-sm">
            <h2 id="scan-summary" className="sr-only">Scan summary</h2>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div><div className="text-[var(--text-muted)]">Status</div><div className="mt-1"><StatusBadge status={scan.status} /></div></div>
              <div><div className="text-[var(--text-muted)]">Progress</div><div className="mt-1">{scan.progress}%</div></div>
              <div><div className="text-[var(--text-muted)]">Project</div><div className="mt-1 break-all font-mono text-xs">{scan.project_id}</div></div>
              <div><div className="text-[var(--text-muted)]">Path</div><div className="mt-1 break-all font-mono text-xs">{scan.path}</div></div>
              <div><div className="text-[var(--text-muted)]">Created</div><div className="mt-1">{scan.created_at?.replace('T', ' ').slice(0, 19)}</div></div>
              <div><div className="text-[var(--text-muted)]">Started</div><div className="mt-1">{scan.started_at ? scan.started_at.replace('T', ' ').slice(0, 19) : '—'}</div></div>
              <div><div className="text-[var(--text-muted)]">Finished</div><div className="mt-1">{scan.finished_at ? scan.finished_at.replace('T', ' ').slice(0, 19) : '—'}</div></div>
              <div><div className="text-[var(--text-muted)]">Error</div><div className="mt-1 break-all">{scan.error_code ?? '—'}</div></div>
            </div>

            {scan.status === 'queued' && (
              <div className="mt-4 rounded-[8px] bg-[var(--bg-secondary)] p-3" role="status">
                Queued (waiting for worker). This page will update automatically.
              </div>
            )}
            {scan.status === 'running' && (
              <div className="mt-4 rounded-[8px] bg-[var(--bg-secondary)] p-3" role="status">
                Scan is running. This page will update automatically.
              </div>
            )}

            {isApiError(cancelMutation.error) && (
              <div className="mt-3 text-sm text-[var(--critical)]" role="alert">{formatApiError(cancelMutation.error)}</div>
            )}
            {canCancel && (
              <div className="mt-4">
                <Button type="button" variant="secondary" disabled={cancelMutation.isPending} onClick={() => cancelMutation.mutate()}>
                  {cancelMutation.isPending ? 'Cancelling...' : 'Cancel scan'}
                </Button>
              </div>
            )}
          </section>

          <section aria-labelledby="severity-counts">
            <h2 id="severity-counts" className="mb-2 text-base font-semibold">Severity counts</h2>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-5 text-sm">
              {(['critical', 'high', 'medium', 'low', 'info'] as const).map((sev) => (
                <div key={sev} className="rounded-[8px] border border-[var(--border)] p-3">
                  <div className="text-[var(--text-muted)] capitalize">{sev}</div>
                  <div className="text-lg font-semibold">{counts[sev]}</div>
                </div>
              ))}
            </div>
          </section>

          <section aria-labelledby="checks-heading">
            <h2 id="checks-heading" className="mb-2 text-base font-semibold">Checks</h2>
            <div className="overflow-x-auto rounded-[10px] border border-[var(--border)]">
              <table className="w-full text-left text-sm">
                <thead className="bg-[var(--bg-secondary)] text-[var(--text-muted)]">
                  <tr>
                    <th className="p-3">Check</th>
                    <th className="p-3">Title</th>
                    <th className="p-3">Outcome</th>
                    <th className="p-3">Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {CHECK_ORDER.map((checkId) => {
                    const outcome = checksById.get(checkId);
                    const meta = CHECK_META[checkId];
                    const displayOutcome = outcome ?? (scan.status === 'completed' || scan.status === 'failed' || scan.status === 'cancelled' ? 'error' : 'queued');
                    return (
                      <tr key={checkId} className="border-t border-[var(--border)] align-top">
                        <td className="p-3 font-mono text-xs whitespace-nowrap">{checkId}</td>
                        <td className="p-3">{meta.title}</td>
                        <td className="p-3"><StatusBadge status={displayOutcome} /></td>
                        <td className="p-3 text-[var(--text-muted)]">{outcome ? outcomeReason(outcome, scan) : (scan.status === 'queued' || scan.status === 'running' ? 'Pending' : 'No result recorded.')}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          <section aria-labelledby="findings-heading">
            <h2 id="findings-heading" className="mb-2 text-base font-semibold">Findings</h2>
            {(scan.findings ?? []).length === 0 ? (
              <EmptyState title="No findings" description={scan.status === 'completed' ? 'No findings were recorded for this scan.' : 'Findings will appear when checks complete.'} />
            ) : (
              <div className="space-y-3">
                {(scan.findings ?? []).map((f) => {
                  const meta = CHECK_META[f.check_id];
                  return (
                    <article key={f.id} className="rounded-[10px] border border-[var(--border)] p-4 text-sm">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs">{f.check_id}</span>
                        <StatusBadge status={f.severity} />
                        <span className="text-[var(--text-muted)]">{f.category}</span>
                        <span className="text-[var(--text-muted)]">Confidence: {f.confidence}</span>
                      </div>
                      <h3 className="mt-2 font-semibold">{meta?.title ?? f.check_id}</h3>
                      <div className="mt-1 text-[var(--text-muted)] break-all">
                        <span className="font-medium text-[var(--text)]">Endpoint: </span>
                        <span>{f.endpoint}</span>
                        {f.subject ? <><span className="font-medium text-[var(--text)]"> · Subject: </span><span>{f.subject}</span></> : null}
                      </div>
                      <div className="mt-3">
                        <div className="text-xs font-medium text-[var(--text-muted)] uppercase tracking-wide">Evidence</div>
                        <pre className="mt-1 whitespace-pre-wrap break-words rounded bg-[var(--bg-secondary)] p-2 text-xs font-mono">{f.evidence}</pre>
                      </div>
                      <div className="mt-3">
                        <div className="text-xs font-medium text-[var(--text-muted)] uppercase tracking-wide">Fix advice</div>
                        <p className="mt-1 whitespace-pre-wrap break-words text-sm">{meta?.fix ?? 'Review the finding evidence and apply the appropriate remediation for this check.'}</p>
                      </div>
                    </article>
                  );
                })}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
