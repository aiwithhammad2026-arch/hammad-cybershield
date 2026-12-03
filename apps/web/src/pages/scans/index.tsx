import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router';
import { apiRequest } from '../../api/client';
import { PageHeader } from '../../components/ui/page-header';
import { LoadingSkeleton } from '../../components/ui/loading-skeleton';
import { ErrorState } from '../../components/ui/error-state';
import { EmptyState } from '../../components/ui/empty-state';
import { StatusBadge } from '../../components/ui/status-badge';

export function ScansPage() {
  type ScanItem = { id: string; path: string; status: string; created_at?: string };
  type ScanList = { items: ScanItem[] };
  const query = useQuery({ queryKey: ['scans'], queryFn: () => apiRequest<ScanList>('/api/v1/scans') });
  const items = query.data?.items ?? [];
  return (
    <div>
      <PageHeader title="Scan History" description="Past scans across your projects." />
      {query.isLoading && <LoadingSkeleton lines={5} />}
      {query.isError && <ErrorState message="Could not load scans." onRetry={() => void query.refetch()} />}
      {!query.isLoading && !query.isError && items.length === 0 && <EmptyState title="No scans yet" description="Start a scan from a verified project to see results here." />}
      {items.length > 0 && (
        <div className="overflow-x-auto rounded-[10px] border border-[var(--border)]">
          <table className="w-full text-left text-sm">
            <thead className="bg-[var(--bg-secondary)] text-[var(--text-muted)]"><tr><th className="p-3">ID</th><th className="p-3">Path</th><th className="p-3">Status</th><th className="p-3">Created</th></tr></thead>
            <tbody>{items.map((s) => (<tr key={s.id} className="border-t border-[var(--border)]"><td className="p-3"><Link className="underline" to={`/scans/${s.id}`}>{s.id}</Link></td><td className="p-3">{s.path}</td><td className="p-3"><StatusBadge status={s.status} /></td><td className="p-3">{s.created_at?.slice(0,10)}</td></tr>))}</tbody>
          </table>
        </div>
      )}
    </div>
  );
}
