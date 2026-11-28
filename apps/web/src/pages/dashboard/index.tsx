import { useQuery } from '@tanstack/react-query';
import { apiRequest } from '../../api/client';
import { PageHeader } from '../../components/ui/page-header';
import { StatCard } from '../../components/ui/stat-card';
import { LoadingSkeleton } from '../../components/ui/loading-skeleton';
import { ErrorState } from '../../components/ui/error-state';
import { PhasePlaceholder } from '../../components/ui/phase-placeholder';

export function DashboardPage() {
  type DashboardSummary = {
    totals?: { projects?: number; scans?: number; findings?: number };
    resolved?: number;
  };
  const query = useQuery({
    queryKey: ['dashboard'],
    queryFn: () => apiRequest<DashboardSummary>('/api/v1/dashboard/summary'),
  });

  return (
    <div>
      <PageHeader title="Overview" description="Your security posture at a glance." />
      {query.isLoading && <LoadingSkeleton lines={5} />}
      {query.isError && <ErrorState message="Could not load dashboard." onRetry={() => void query.refetch()} />}
      {query.data && (
        <div className="space-y-6">
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard label="Projects" value={query.data.totals?.projects ?? 0} />
            <StatCard label="Scans" value={query.data.totals?.scans ?? 0} />
            <StatCard label="Open findings" value={query.data.totals?.findings ?? 0} />
            <StatCard label="Resolved" value={query.data.resolved ?? 0} />
          </div>
          <PhasePlaceholder phase="Phase 7" title="Full dashboard analytics" />
        </div>
      )}
    </div>
  );
}
