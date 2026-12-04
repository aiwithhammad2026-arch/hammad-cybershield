import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router';
import { isApiError } from '../../api/client';
import { listProjects, type ProjectResponse } from '../../api/projects';
import { cancelScan, createScan, getScan, type ScanDetailResponse } from '../../api/scans';
import { Button } from '../../components/ui/button';
import { EmptyState } from '../../components/ui/empty-state';
import { ErrorState } from '../../components/ui/error-state';
import { Input } from '../../components/ui/input';
import { LoadingSkeleton } from '../../components/ui/loading-skeleton';
import { PageHeader } from '../../components/ui/page-header';
import { StatusBadge } from '../../components/ui/status-badge';

const SCAN_ERROR_MESSAGES: Record<string, string> = {
  REVERIFY_FAILED: 'We could not re-verify your domain. Check your DNS record or verification file, then try again.',
  WORKER_TIMEOUT: 'The scan worker stopped responding. Please try again.',
};

function friendlyScanError(code: string | null | undefined): string | null {
  if (!code) return null;
  return SCAN_ERROR_MESSAGES[code] ?? 'The scan could not be completed. Please try again.';
}

function formatApiError(err: unknown): string {
  if (isApiError(err)) {
    if (err.code === 'DOMAIN_NOT_VERIFIED') return 'Verify this domain before scanning.';
    if (err.code === 'SCAN_ALREADY_ACTIVE') return 'A scan is already active for this project.';
    if (err.code === 'RATE_LIMITED') {
      const s = err.retryAfter;
      return s != null ? `Too many scan requests. Try again in ${s} seconds.` : 'Too many scan requests. Try again later.';
    }
    if (err.code === 'VALIDATION_ERROR') return err.message || 'Invalid scan request.';
    if (err.status === 404) return 'Scan or project was not found.';
    return err.message || 'Request failed.';
  }
  return 'Request failed.';
}

export function ScannerPage() {
  const qc = useQueryClient();
  const [projectId, setProjectId] = useState('');
  const [path, setPath] = useState('/');
  const [authorized, setAuthorized] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [activeScanId, setActiveScanId] = useState<string | null>(null);
  const [queuedSince, setQueuedSince] = useState<number | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const submitLock = useRef(false);
  const didAutoSelectProject = useRef(false);

  const projectsQuery = useQuery({
    queryKey: ['projects', 'scanner'],
    queryFn: () => listProjects({ page: 1, page_size: 100, sort: 'name' }),
  });

  const projects = useMemo(() => projectsQuery.data?.items ?? [], [projectsQuery.data?.items]);
  const verifiedProjects = useMemo(() => projects.filter((p) => Boolean(p.verified_at)), [projects]);
  const unverifiedProjects = useMemo(() => projects.filter((p) => !p.verified_at), [projects]);

  useEffect(() => {
    if (!didAutoSelectProject.current && !projectId && verifiedProjects.length > 0) {
      setProjectId(verifiedProjects[0].id);
      didAutoSelectProject.current = true;
    }
  }, [projectId, verifiedProjects]);

  const scanQuery = useQuery({
    queryKey: ['scan', activeScanId],
    queryFn: () => getScan(activeScanId!),
    enabled: Boolean(activeScanId),
    refetchInterval: (query) => {
      const status = (query.state.data as ScanDetailResponse | undefined)?.status;
      return status === 'queued' || status === 'running' ? 2000 : false;
    },
  });

  useEffect(() => {
    const status = scanQuery.data?.status;
    if (status === 'queued') {
      setQueuedSince((prev) => prev ?? Date.now());
    } else if (status) {
      setQueuedSince(null);
    }
  }, [scanQuery.data?.status]);

  useEffect(() => {
    if (!queuedSince) return;
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [queuedSince]);

  const createMutation = useMutation({
    mutationFn: createScan,
    onMutate: () => {
      submitLock.current = true;
    },
    onSuccess: async (scan) => {
      setFormError(null);
      setFieldErrors({});
      setActiveScanId(scan.id);
      setQueuedSince(scan.status === 'queued' ? Date.now() : null);
      await qc.invalidateQueries({ queryKey: ['scans'] });
    },
    onError: (err) => {
      if (isApiError(err)) {
        setFieldErrors(err.fields ?? {});
        setFormError(formatApiError(err));
      } else {
        setFormError('Could not start scan.');
      }
    },
    onSettled: () => {
      submitLock.current = false;
    },
  });

  const cancelMutation = useMutation({
    mutationFn: (scanId: string) => cancelScan(scanId),
    onSuccess: async (scan) => {
      setActiveScanId(scan.id);
      await qc.invalidateQueries({ queryKey: ['scan', scan.id] });
      await qc.invalidateQueries({ queryKey: ['scans'] });
    },
    onError: (err) => {
      setFormError(formatApiError(err));
    },
  });

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    setFormError(null);
    const nextErrors: Record<string, string> = {};
    if (!projectId) nextErrors.project_id = 'Select a verified project.';
    const trimmedPath = path.trim() || '/';
    if (!trimmedPath.startsWith('/')) nextErrors.path = "Path must start with '/'.";
    if (!authorized) nextErrors.authorized = 'You must confirm authorization before starting a scan.';
    setFieldErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) return;
    if (submitLock.current || createMutation.isPending) return;
    createMutation.mutate({ project_id: projectId, path: trimmedPath, authorized: true });
  }

  const activeScan = scanQuery.data;
  const queuedTooLong = Boolean(queuedSince && now - queuedSince > 30_000 && activeScan?.status === 'queued');
  const canCancel = activeScan?.status === 'queued' || activeScan?.status === 'running';

  return (
    <div className="space-y-6">
      <PageHeader title="Website Scanner" description="Run a passive scan for a verified domain you own." />

      <section aria-labelledby="scan-form-heading" className="rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-4 sm:p-6">
        <h2 id="scan-form-heading" className="text-base font-semibold">Start a scan</h2>
        <p className="mt-1 text-sm text-[var(--text-muted)]">
          Only scan domains you own or have explicit authorization to test.
        </p>

        {projectsQuery.isLoading && <LoadingSkeleton lines={4} />}
        {projectsQuery.isError && (
          <ErrorState
            message={isApiError(projectsQuery.error) ? projectsQuery.error.message : 'Could not load projects.'}
            onRetry={() => void projectsQuery.refetch()}
          />
        )}

        {!projectsQuery.isLoading && !projectsQuery.isError && (
          <form className="mt-4 space-y-4" onSubmit={onSubmit} noValidate>
            <label className="flex flex-col gap-1 text-sm">
              <span className="font-medium">Verified project</span>
              <select
                className="min-h-10 rounded-[6px] border border-[var(--border-control)] bg-[var(--surface)] px-3 py-2 text-[var(--text)]"
                value={projectId}
                onChange={(e) => setProjectId(e.target.value)}
                aria-describedby={fieldErrors.project_id ? 'project-error' : undefined}
              >
                <option value="">Select a project</option>
                {verifiedProjects.map((p: ProjectResponse) => (
                  <option key={p.id} value={p.id}>{p.name} ({p.domain})</option>
                ))}
              </select>
              {fieldErrors.project_id ? <span id="project-error" className="text-xs text-[var(--critical)]">{fieldErrors.project_id}</span> : null}
            </label>

            {unverifiedProjects.length > 0 && (
              <div className="rounded-[8px] border border-[var(--border)] bg-[var(--bg-secondary)] p-3 text-sm">
                <div className="font-medium">Unverified projects</div>
                <p className="mt-1 text-[var(--text-muted)]">Verify ownership before scanning these domains.</p>
                <ul className="mt-2 space-y-1">
                  {unverifiedProjects.map((p) => (
                    <li key={p.id}>
                      <span>{p.name} ({p.domain}) </span>
                      <Link className="underline" to={`/projects/${p.id}`}>Verify</Link>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {verifiedProjects.length === 0 && (
              <EmptyState
                title="No verified projects"
                description="Add and verify a project before starting a scan."
                action={<Link className="underline" to="/projects">Go to projects</Link>}
              />
            )}

            <Input
              label="Path (optional)"
              name="path"
              value={path}
              onChange={(e) => setPath(e.target.value)}
              error={fieldErrors.path}
              placeholder="/"
              autoComplete="off"
              maxLength={512}
            />

            <label className="flex items-start gap-2 text-sm">
              <input
                type="checkbox"
                className="mt-1 h-4 w-4"
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
                aria-describedby={fieldErrors.authorized ? 'auth-error' : undefined}
              />
              <span>
                I own this domain or have explicit authorization to scan it.
                {fieldErrors.authorized ? <span id="auth-error" className="block text-xs text-[var(--critical)]">{fieldErrors.authorized}</span> : null}
              </span>
            </label>

            {formError && <div role="alert" className="text-sm text-[var(--critical)]">{formError}</div>}

            <div className="flex flex-wrap gap-2">
              <Button type="submit" disabled={createMutation.isPending || submitLock.current || !projectId || !authorized}>
                {createMutation.isPending ? 'Starting...' : 'Start scan'}
              </Button>
              {activeScanId ? <Link className="inline-flex items-center text-sm underline" to={`/scans/${activeScanId}`}>View scan details</Link> : null}
            </div>
          </form>
        )}
      </section>

      {activeScanId && (
        <section aria-labelledby="scan-status-heading" className="rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-4 sm:p-6">
          <h2 id="scan-status-heading" className="text-base font-semibold">Scan status</h2>
          {scanQuery.isLoading && <LoadingSkeleton lines={3} />}
          {scanQuery.isError && (
            <ErrorState
              message={isApiError(scanQuery.error) ? scanQuery.error.message : 'Could not load scan status.'}
              onRetry={() => void scanQuery.refetch()}
            />
          )}
          {activeScan && (
            <div className="mt-3 space-y-3 text-sm">
              <div className="flex flex-wrap items-center gap-3">
                <div><span className="text-[var(--text-muted)]">Status: </span><StatusBadge status={activeScan.status} /></div>
                <div><span className="text-[var(--text-muted)]">Progress: </span>{activeScan.progress}%</div>
                <div className="font-mono text-xs text-[var(--text-muted)] break-all">{activeScan.id}</div>
              </div>

              {activeScan.status === 'queued' && (
                <div className="rounded-[8px] border border-[var(--border)] bg-[var(--bg-secondary)] p-3" role="status">
                  <p>Queued (waiting for worker).</p>
                  {queuedTooLong ? <p className="mt-1 text-[var(--medium)]">Is the worker running? Start the worker process and this scan will begin automatically.</p> : null}
                </div>
              )}

              {friendlyScanError(activeScan.error_code) ? (
                <div className="text-[var(--critical)]" role="status">{friendlyScanError(activeScan.error_code)}</div>
              ) : null}

              <div className="flex flex-wrap gap-2">
                {canCancel ? (
                  <Button
                    type="button"
                    variant="secondary"
                    disabled={cancelMutation.isPending}
                    onClick={() => activeScanId && cancelMutation.mutate(activeScanId)}
                  >
                    {cancelMutation.isPending ? 'Cancelling...' : 'Cancel scan'}
                  </Button>
                ) : null}
                <Link className="inline-flex items-center text-sm underline" to={`/scans/${activeScanId}`}>Open full scan detail</Link>
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
