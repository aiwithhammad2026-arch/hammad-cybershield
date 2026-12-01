import { useState, type FormEvent } from 'react';
import { Link, useNavigate, useParams } from 'react-router';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { isApiError } from '../../api/client';
import {
  deleteProject,
  getProject,
  updateProject,
  verifyProject,
  type ProjectVerifyRequest,
} from '../../api/projects';
import { Button } from '../../components/ui/button';
import { ErrorState } from '../../components/ui/error-state';
import { Input } from '../../components/ui/input';
import { LoadingSkeleton } from '../../components/ui/loading-skeleton';
import { PageHeader } from '../../components/ui/page-header';

function CopyButton({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  async function onCopy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  }
  return (
    <Button type="button" variant="secondary" onClick={() => void onCopy()} aria-label={label}>
      {copied ? 'Copied' : label}
    </Button>
  );
}

export function ProjectDetailPage() {
  const { id } = useParams<{ id: string }>();
  const projectId = id ?? '';
  const navigate = useNavigate();
  const qc = useQueryClient();

  const [name, setName] = useState('');
  const [nameTouched, setNameTouched] = useState(false);
  const [renameError, setRenameError] = useState<string | null>(null);
  const [renameFieldError, setRenameFieldError] = useState<string | null>(null);
  const [verifyMessage, setVerifyMessage] = useState<{ kind: 'success' | 'error' | 'info'; text: string } | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const query = useQuery({
    queryKey: ['project', projectId],
    queryFn: () => getProject(projectId),
    enabled: Boolean(projectId),
  });

  const project = query.data?.project;
  const currentName = nameTouched ? name : (project?.name ?? '');

  const renameMutation = useMutation({
    mutationFn: (nextName: string) => updateProject(projectId, { name: nextName }),
    onSuccess: async () => {
      setRenameError(null);
      setRenameFieldError(null);
      setNameTouched(false);
      await qc.invalidateQueries({ queryKey: ['project', projectId] });
      await qc.invalidateQueries({ queryKey: ['projects'] });
    },
    onError: (err) => {
      if (isApiError(err)) {
        setRenameFieldError(err.fields.name ?? null);
        setRenameError(err.code === 'VALIDATION_ERROR' ? null : err.message);
        if (err.status === 404) setRenameError('Project not found.');
        return;
      }
      setRenameError('Could not rename project.');
    },
  });

  const deleteMutation = useMutation({
    mutationFn: () => deleteProject(projectId),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['projects'] });
      navigate('/projects', { replace: true });
    },
    onError: (err) => {
      if (isApiError(err)) {
        setDeleteError(err.status === 404 ? 'Project not found.' : err.message);
        return;
      }
      setDeleteError('Could not delete project.');
    },
  });

  const verifyMutation = useMutation({
    mutationFn: (body: ProjectVerifyRequest) => verifyProject(projectId, body),
    onSuccess: async (res) => {
      if (res.verified) {
        setVerifyMessage({ kind: 'success', text: res.message || 'Domain verified.' });
      } else {
        setVerifyMessage({ kind: 'error', text: res.message || 'Verification failed.' });
      }
      await qc.invalidateQueries({ queryKey: ['project', projectId] });
      await qc.invalidateQueries({ queryKey: ['projects'] });
    },
    onError: (err) => {
      if (isApiError(err)) {
        if (err.status === 429) {
          const wait = err.retryAfter;
          const waitText = wait != null ? ` Please wait ${wait} seconds before trying again.` : ' Please wait before trying again.';
          setVerifyMessage({ kind: 'error', text: `Too many verification attempts.${waitText}` });
          return;
        }
        if (err.status === 404) {
          setVerifyMessage({ kind: 'error', text: 'Project not found.' });
          return;
        }
        setVerifyMessage({ kind: 'error', text: err.message || 'Could not verify domain.' });
        return;
      }
      setVerifyMessage({ kind: 'error', text: 'Could not verify domain.' });
    },
  });

  function onRenameSubmit(e: FormEvent) {
    e.preventDefault();
    setRenameError(null);
    const trimmedName = currentName.trim();
    if (!trimmedName) {
      setRenameFieldError('Enter a project name.');
      return;
    }
    setRenameFieldError(null);
    renameMutation.mutate(trimmedName);
  }

  function onDelete() {
    setDeleteError(null);
    deleteMutation.mutate();
  }

  if (query.isLoading) {
    return (
      <div>
        <PageHeader title="Project detail" description="Loading project..." />
        <LoadingSkeleton lines={5} />
      </div>
    );
  }

  if (query.isError) {
    const msg = isApiError(query.error)
      ? query.error.status === 404 ? 'Project not found.' : query.error.message
      : 'Could not load project.';
    return (
      <div className="space-y-4">
        <PageHeader title="Project detail" description="Project information and verification." />
        <ErrorState message={msg} onRetry={() => void query.refetch()} />
        <Link className="text-sm text-[var(--accent)] underline" to="/projects">Back to projects</Link>
      </div>
    );
  }

  if (!project) return null;

  const token = project.verification_token ?? '';
  const dnsValue = `cybershield-verify=${token}`;
  const fileUrl = `https://${project.domain}/.well-known/cybershield.txt`;
  const busy = renameMutation.isPending || deleteMutation.isPending || verifyMutation.isPending;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
        <PageHeader title={project.name} description={project.domain} />
        <Link className="text-sm text-[var(--accent)] underline self-start" to="/projects">Back to projects</Link>
      </div>

      <section aria-labelledby="project-details-heading" className="rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-4 sm:p-6">
        <h2 id="project-details-heading" className="text-base font-semibold">Details</h2>
        <dl className="mt-4 grid gap-3 text-sm sm:grid-cols-2">
          <div><dt className="text-[var(--text-muted)]">Domain</dt><dd className="font-medium break-all">{project.domain}</dd></div>
          <div><dt className="text-[var(--text-muted)]">Status</dt><dd className="font-medium">{project.verified_at ? 'Verified' : 'Unverified'}</dd></div>
          <div><dt className="text-[var(--text-muted)]">Created</dt><dd>{project.created_at?.slice(0, 10) ?? '-'}</dd></div>
          <div><dt className="text-[var(--text-muted)]">Last scan</dt><dd>{project.last_scan_at?.slice(0, 10) ?? 'No scans yet'}</dd></div>
        </dl>
      </section>

      <section aria-labelledby="rename-heading" className="rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-4 sm:p-6">
        <h2 id="rename-heading" className="text-base font-semibold">Rename project</h2>
        <p className="mt-1 text-sm text-[var(--text-muted)]">The domain cannot be edited. Create a new project if you need a different domain.</p>
        <form className="mt-4 max-w-md space-y-4" onSubmit={onRenameSubmit} noValidate>
          <Input
            label="Project name"
            name="name"
            value={currentName}
            onChange={(e) => { setName(e.target.value); setNameTouched(true); }}
            error={renameFieldError ?? undefined}
            maxLength={100}
            required
          />
          {renameError && <p role="alert" className="text-sm text-[var(--critical)]">{renameError}</p>}
          <Button type="submit" disabled={renameMutation.isPending || busy}>{renameMutation.isPending ? 'Saving...' : 'Save name'}</Button>
        </form>
      </section>

      <section aria-labelledby="verify-heading" className="rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-4 sm:p-6 space-y-4">
        <div>
          <h2 id="verify-heading" className="text-base font-semibold">Domain verification</h2>
          <p className="mt-1 text-sm text-[var(--text-muted)]">Verify ownership using DNS or a file. Only the exact domain is checked.</p>
        </div>

        <div className="grid gap-4 lg:grid-cols-2">
          <div className="rounded-[8px] border border-[var(--border)] p-4 space-y-3">
            <h3 className="font-medium">DNS verification</h3>
            <p className="text-sm text-[var(--text-muted)]">Add a <strong>TXT</strong> record on the exact domain with this value:</p>
            <div className="rounded-[6px] bg-[var(--bg-secondary)] p-3 text-sm break-all font-mono" aria-label="DNS TXT value">{dnsValue}</div>
            <div className="flex flex-wrap gap-2">
              <CopyButton value={dnsValue} label="Copy value" />
              <Button type="button" variant="secondary" onClick={() => { setVerifyMessage(null); verifyMutation.mutate({ method: 'dns' }); }} disabled={busy || !token}>
                {verifyMutation.isPending ? 'Checking...' : 'Verify with DNS'}
              </Button>
            </div>
          </div>

          <div className="rounded-[8px] border border-[var(--border)] p-4 space-y-3">
            <h3 className="font-medium">File verification</h3>
            <p className="text-sm text-[var(--text-muted)]">Host a file at this HTTPS URL containing only the token:</p>
            <div className="rounded-[6px] bg-[var(--bg-secondary)] p-3 text-sm break-all font-mono" aria-label="Verification file URL">{fileUrl}</div>
            <p className="text-sm text-[var(--text-muted)]">File contents (only the token):</p>
            <div className="rounded-[6px] bg-[var(--bg-secondary)] p-3 text-sm break-all font-mono" aria-label="Verification token">{token}</div>
            <div className="flex flex-wrap gap-2">
              <CopyButton value={fileUrl} label="Copy URL" />
              <CopyButton value={token} label="Copy token" />
              <Button type="button" variant="secondary" onClick={() => { setVerifyMessage(null); verifyMutation.mutate({ method: 'file' }); }} disabled={busy || !token}>
                {verifyMutation.isPending ? 'Checking...' : 'Verify with file'}
              </Button>
            </div>
          </div>
        </div>

        {verifyMessage && (
          <p role="status" className={`text-sm ${verifyMessage.kind === 'success' ? 'text-[var(--success)]' : verifyMessage.kind === 'error' ? 'text-[var(--critical)]' : 'text-[var(--text-muted)]'}`}>
            {verifyMessage.text}
          </p>
        )}
      </section>

      <section aria-labelledby="delete-heading" className="rounded-[10px] border border-[var(--critical)] bg-[var(--surface)] p-4 sm:p-6">
        <h2 id="delete-heading" className="text-base font-semibold text-[var(--critical)]">Delete project</h2>
        <p className="mt-1 text-sm text-[var(--text-muted)]">This removes the project. This action cannot be undone.</p>
        {!confirmDelete ? (
          <div className="mt-4">
            <Button type="button" variant="danger" onClick={() => setConfirmDelete(true)} disabled={busy}>Delete project</Button>
          </div>
        ) : (
          <div className="mt-4 space-y-3" role="alertdialog" aria-label="Confirm delete project">
            <p className="text-sm font-medium">Are you sure you want to delete <span className="font-semibold">{project.name}</span>?</p>
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="danger" onClick={onDelete} disabled={deleteMutation.isPending}>
                {deleteMutation.isPending ? 'Deleting...' : 'Confirm delete'}
              </Button>
              <Button type="button" variant="secondary" onClick={() => { setConfirmDelete(false); setDeleteError(null); }} disabled={deleteMutation.isPending}>
                Cancel
              </Button>
            </div>
          </div>
        )}
        {deleteError && <p role="alert" className="mt-3 text-sm text-[var(--critical)]">{deleteError}</p>}
      </section>
    </div>
  );
}
