import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router';
import { isApiError } from '../../api/client';
import { createProject, listProjects, type ProjectResponse } from '../../api/projects';
import { Button } from '../../components/ui/button';
import { EmptyState } from '../../components/ui/empty-state';
import { ErrorState } from '../../components/ui/error-state';
import { Input } from '../../components/ui/input';
import { LoadingSkeleton } from '../../components/ui/loading-skeleton';
import { PageHeader } from '../../components/ui/page-header';

const PAGE_SIZE = 20;

function getFieldError(fields: Record<string, string>, key: string): string | undefined {
  return fields[key] || undefined;
}

export function ProjectsPage() {
  const qc = useQueryClient();
  const [page, setPage] = useState(1);
  const [q, setQ] = useState('');
  const [qInput, setQInput] = useState('');
  const [verified, setVerified] = useState<'all' | 'verified' | 'unverified'>('all');
  const [name, setName] = useState('');
  const [domain, setDomain] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});

  const verifiedParam = verified === 'all' ? undefined : verified === 'verified';
  const query = useQuery({
    queryKey: ['projects', { page, pageSize: PAGE_SIZE, q, verified }],
    queryFn: () => listProjects({ page, page_size: PAGE_SIZE, q: q || undefined, verified: verifiedParam }),
  });

  const createMutation = useMutation({
    mutationFn: createProject,
    onSuccess: async () => {
      setName('');
      setDomain('');
      setFieldErrors({});
      setFormError(null);
      setPage(1);
      await qc.invalidateQueries({ queryKey: ['projects'] });
    },
    onError: (err) => {
      if (isApiError(err)) {
        setFieldErrors(err.fields);
        if (err.code === 'PROJECT_EXISTS') {
          setFormError('A project with this domain already exists.');
        } else if (err.code === 'INVALID_TARGET') {
          setFieldErrors((prev) => ({ ...prev, domain: prev.domain || 'Enter a valid domain.' }));
          setFormError(null);
        } else if (err.code === 'VALIDATION_ERROR') {
          setFormError(null);
        } else {
          setFormError(err.message || 'Could not create project.');
        }
        return;
      }
      setFormError('Could not create project.');
    },
  });

  function onSearchSubmit(e: FormEvent) {
    e.preventDefault();
    setPage(1);
    setQ(qInput.trim());
  }

  function onCreateSubmit(e: FormEvent) {
    e.preventDefault();
    setFormError(null);
    const nextErrors: Record<string, string> = {};
    const trimmedName = name.trim();
    const trimmedDomain = domain.trim();
    if (!trimmedName) nextErrors.name = 'Enter a project name.';
    if (!trimmedDomain) nextErrors.domain = 'Enter a domain.';
    setFieldErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) return;
    createMutation.mutate({ name: trimmedName, domain: trimmedDomain });
  }

  const items = query.data?.items ?? [];
  const total = query.data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="space-y-6">
      <PageHeader title="Projects" description="Domains you own and verify." />

      <section aria-labelledby="create-project-heading" className="rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-4 sm:p-6">
        <h2 id="create-project-heading" className="text-base font-semibold">Add project</h2>
        <p className="mt-1 text-sm text-[var(--text-muted)]">Add a domain you own. You can verify ownership after creating the project.</p>
        <form className="mt-4 grid gap-4 sm:grid-cols-2" onSubmit={onCreateSubmit} noValidate>
          <Input
            label="Project name"
            name="name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            error={getFieldError(fieldErrors, 'name')}
            autoComplete="off"
            maxLength={100}
            required
          />
          <Input
            label="Domain"
            name="domain"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            error={getFieldError(fieldErrors, 'domain')}
            autoComplete="off"
            maxLength={255}
            placeholder="example.com"
            required
          />
          {formError && (
            <div className="sm:col-span-2" role="alert">
              <p className="text-sm text-[var(--critical)]">{formError}</p>
            </div>
          )}
          <div className="sm:col-span-2">
            <Button type="submit" disabled={createMutation.isPending}>
              {createMutation.isPending ? 'Creating...' : 'Create project'}
            </Button>
          </div>
        </form>
      </section>

      <section aria-labelledby="projects-list-heading" className="space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <h2 id="projects-list-heading" className="text-base font-semibold">Your projects</h2>
            <p className="text-sm text-[var(--text-muted)]">Search, filter, and open a project for verification and details.</p>
          </div>
          <form className="flex flex-col gap-2 sm:flex-row sm:items-end" onSubmit={onSearchSubmit} role="search">
            <Input
              label="Search"
              name="q"
              value={qInput}
              onChange={(e) => setQInput(e.target.value)}
              placeholder="Name or domain"
              autoComplete="off"
            />
            <label className="flex flex-col gap-1 text-sm">
              <span className="font-medium">Verified</span>
              <select
                className="min-h-10 rounded-[6px] border border-[var(--border-control)] bg-[var(--surface)] px-3 py-2 text-[var(--text)]"
                value={verified}
                onChange={(e) => {
                  setVerified(e.target.value as 'all' | 'verified' | 'unverified');
                  setPage(1);
                }}
              >
                <option value="all">All</option>
                <option value="verified">Verified</option>
                <option value="unverified">Unverified</option>
              </select>
            </label>
            <Button type="submit" variant="secondary">Search</Button>
          </form>
        </div>

        {query.isLoading && <LoadingSkeleton lines={4} />}
        {query.isError && (
          <ErrorState
            message={isApiError(query.error) ? query.error.message : 'Could not load projects.'}
            onRetry={() => void query.refetch()}
          />
        )}
        {!query.isLoading && !query.isError && items.length === 0 && (
          <EmptyState
            title={q || verified !== 'all' ? 'No matching projects' : 'No projects yet'}
            description={q || verified !== 'all' ? 'Try a different search or filter.' : 'Create your first project above.'}
          />
        )}

        {items.length > 0 && (
          <div className="space-y-3">
            {items.map((p: ProjectResponse) => (
              <Link
                key={p.id}
                to={`/projects/${p.id}`}
                className="block rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-4 hover:bg-[var(--surface-raised)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)]"
              >
                <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
                  <span className="font-medium text-[var(--text)]">{p.name}</span>
                  <span className={`text-xs font-medium ${p.verified_at ? 'text-[var(--success)]' : 'text-[var(--text-muted)]'}`}>
                    {p.verified_at ? 'Verified' : 'Unverified'}
                  </span>
                </div>
                <p className="mt-1 text-sm text-[var(--text-muted)] break-all">{p.domain}</p>
              </Link>
            ))}
          </div>
        )}

        {!query.isLoading && !query.isError && total > 0 && (
          <nav className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between" aria-label="Projects pagination">
            <p className="text-sm text-[var(--text-muted)]">
              Page {page} of {totalPages} ({total} total)
            </p>
            <div className="flex gap-2">
              <Button
                variant="secondary"
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                disabled={page <= 1 || query.isFetching}
              >
                Previous
              </Button>
              <Button
                variant="secondary"
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                disabled={page >= totalPages || query.isFetching}
              >
                Next
              </Button>
            </div>
          </nav>
        )}
      </section>
    </div>
  );
}
