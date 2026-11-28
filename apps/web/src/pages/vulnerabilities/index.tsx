import { useQuery } from '@tanstack/react-query';
import { apiRequest } from '../../api/client';
import { PageHeader } from '../../components/ui/page-header';
import { LoadingSkeleton } from '../../components/ui/loading-skeleton';
import { ErrorState } from '../../components/ui/error-state';
import { EmptyState } from '../../components/ui/empty-state';
import { SeverityBadge } from '../../components/ui/severity-badge';

export function VulnerabilitiesPage() {
  type FindingItem = { id: string; severity: string; check_id: string; category: string; endpoint: string };
  type FindingList = { items: FindingItem[] };
  const query = useQuery({ queryKey: ['findings'], queryFn: () => apiRequest<FindingList>('/api/v1/findings') });
  const items = query.data?.items ?? [];
  return (
    <div>
      <PageHeader title="Vulnerabilities" description="Findings across your verified projects." />
      {query.isLoading && <LoadingSkeleton lines={5} />}
      {query.isError && <ErrorState message="Could not load findings." onRetry={() => void query.refetch()} />}
      {!query.isLoading && !query.isError && items.length === 0 && <EmptyState title="No findings" description="Findings will appear after scans." />}
      {items.length > 0 && (
        <div className="space-y-3">
          {items.map((f) => (
            <div key={f.id} className="rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-4">
              <div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={f.severity} /><span className="text-sm font-medium">{f.check_id}</span><span className="text-xs text-[var(--text-muted)]">{f.category}</span></div>
              <p className="mt-2 text-sm text-[var(--text-muted)]">{f.endpoint}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
