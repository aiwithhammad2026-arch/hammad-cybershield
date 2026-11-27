import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router';
import { apiRequest } from '../../api/client';
import { PageHeader } from '../../components/ui/page-header';
import { LoadingSkeleton } from '../../components/ui/loading-skeleton';
import { ErrorState } from '../../components/ui/error-state';
import { EmptyState } from '../../components/ui/empty-state';

export function ProjectsPage() {
  type ProjectItem = { id: string; name: string; domain: string; verified_at?: string | null };
  type ProjectList = { items: ProjectItem[] };
  const query = useQuery({ queryKey: ['projects'], queryFn: () => apiRequest<ProjectList>('/api/v1/projects') });
  const items = query.data?.items ?? [];
  return (
    <div>
      <PageHeader title="Projects" description="Domains you own and verify." />
      {query.isLoading && <LoadingSkeleton lines={4} />}
      {query.isError && <ErrorState message="Could not load projects." onRetry={() => void query.refetch()} />}
      {!query.isLoading && !query.isError && items.length === 0 && <EmptyState title="No projects" description="Add a project in Phase 5." />}
      <div className="space-y-3">
        {items.map((p) => (
          <Link key={p.id} to={`/projects/${p.id}`} className="block rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-4 hover:bg-[var(--surface-raised)]">
            <div className="flex items-center justify-between"><span className="font-medium">{p.name}</span><span className="text-xs text-[var(--text-muted)]">{p.verified_at ? 'Verified' : 'Unverified'}</span></div>
            <p className="mt-1 text-sm text-[var(--text-muted)]">{p.domain}</p>
          </Link>
        ))}
      </div>
    </div>
  );
}
