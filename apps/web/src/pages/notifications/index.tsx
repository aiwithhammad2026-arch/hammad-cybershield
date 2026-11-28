import { useQuery } from '@tanstack/react-query';
import { apiRequest } from '../../api/client';
import { PageHeader } from '../../components/ui/page-header';
import { LoadingSkeleton } from '../../components/ui/loading-skeleton';
import { ErrorState } from '../../components/ui/error-state';
import { EmptyState } from '../../components/ui/empty-state';

export function NotificationsPage() {
  type NotificationItem = { id: string; type: string; created_at: string };
  type NotificationList = { items: NotificationItem[] };
  const query = useQuery({ queryKey: ['notifications'], queryFn: () => apiRequest<NotificationList>('/api/v1/notifications') });
  const items = query.data?.items ?? [];
  return (
    <div>
      <PageHeader title="Notifications" description="Scan and security events." />
      {query.isLoading && <LoadingSkeleton lines={4} />}
      {query.isError && <ErrorState message="Could not load notifications." onRetry={() => void query.refetch()} />}
      {!query.isLoading && !query.isError && items.length === 0 && <EmptyState title="No notifications" description="You're all caught up." />}
      <div className="space-y-3">{items.map((n) => (<div key={n.id} className="rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-4"><p className="text-sm font-medium">{n.type}</p><p className="text-xs text-[var(--text-muted)]">{n.created_at}</p></div>))}</div>
    </div>
  );
}
