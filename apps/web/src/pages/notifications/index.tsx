import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router';
import { isApiError } from '../../api/client';
import {
  listNotifications,
  markAllNotificationsRead,
  markNotificationRead,
  type NotificationResponse,
} from '../../api/notifications';
import { Button } from '../../components/ui/button';
import { EmptyState } from '../../components/ui/empty-state';
import { ErrorState } from '../../components/ui/error-state';
import { LoadingSkeleton } from '../../components/ui/loading-skeleton';
import { PageHeader } from '../../components/ui/page-header';

const PAGE_SIZE = 20;

function formatDate(value: string | undefined): string {
  if (!value) return '-';
  return value.slice(0, 19).replace('T', ' ');
}

function asString(value: unknown): string | null {
  return typeof value === 'string' && value ? value : null;
}

function asNumber(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : 0;
}

function notificationText(n: NotificationResponse): { title: string; detail: string } {
  const payload = (n.payload ?? {}) as Record<string, unknown>;
  const critical = asNumber(payload.critical_count);
  const high = asNumber(payload.high_count);
  const newFindings = asNumber(payload.new_findings_count);

  switch (n.type) {
    case 'scan_completed':
      return {
        title: 'Scan completed',
        detail:
          newFindings > 0
            ? `Scan finished. ${newFindings} new critical/high finding${newFindings === 1 ? '' : 's'} (${critical} critical, ${high} high).`
            : 'Scan finished with no new critical/high findings.',
      };
    case 'scan_failed':
      return { title: 'Scan failed', detail: 'A scan could not be completed. Open the scan for details.' };
    case 'new_findings':
      return {
        title: 'New findings detected',
        detail: `${newFindings} new critical/high finding${newFindings === 1 ? '' : 's'} (${critical} critical, ${high} high).`,
      };
    default:
      return { title: 'Notification', detail: 'You have a new notification.' };
  }
}

export function NotificationsPage() {
  const [page, setPage] = useState(1);
  const [unreadOnly, setUnreadOnly] = useState(false);
  const qc = useQueryClient();

  const query = useQuery({
    queryKey: ['notifications', { page, unreadOnly }],
    queryFn: () => listNotifications({ page, page_size: PAGE_SIZE, unread_only: unreadOnly }),
    refetchOnWindowFocus: true,
  });

  const markReadMutation = useMutation({
    mutationFn: (id: string) => markNotificationRead(id, { read: true }),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['notifications'] });
    },
  });

  const markAllMutation = useMutation({
    mutationFn: () => markAllNotificationsRead(),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['notifications'] });
    },
  });

  const items = query.data?.items ?? [];
  const total = query.data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const unreadCount = query.data?.unread_count ?? 0;

  function onMarkRead(n: NotificationResponse) {
    if (n.read_at) return;
    markReadMutation.mutate(n.id);
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Notifications"
        description="Scan and security events."
        actions={
          <Button
            type="button"
            variant="secondary"
            disabled={markAllMutation.isPending || unreadCount === 0}
            onClick={() => markAllMutation.mutate()}
          >
            {markAllMutation.isPending ? 'Marking...' : 'Mark all as read'}
          </Button>
        }
      />

      <div className="flex flex-wrap items-center gap-3">
        <label className="flex min-h-10 items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={unreadOnly}
            onChange={(e) => {
              setUnreadOnly(e.target.checked);
              setPage(1);
            }}
          />
          <span>Unread only</span>
        </label>
        <span className="text-sm text-[var(--text-muted)]" aria-live="polite">
          {unreadCount} unread
        </span>
      </div>

      {query.isLoading && <LoadingSkeleton lines={5} />}
      {query.isError && (
        <ErrorState
          message={isApiError(query.error) ? query.error.message : 'Could not load notifications.'}
          onRetry={() => void query.refetch()}
        />
      )}
      {!query.isLoading && !query.isError && items.length === 0 && (
        <EmptyState
          title={unreadOnly ? 'No unread notifications' : 'No notifications'}
          description={unreadOnly ? 'You have read all notifications.' : "You're all caught up."}
        />
      )}

      {items.length > 0 && (
        <div className="space-y-3">
          <ul className="space-y-3" aria-label="Notifications list">
            {items.map((n) => {
              const text = notificationText(n);
              const payload = (n.payload ?? {}) as Record<string, unknown>;
              const scanId = asString(payload.scan_id);
              const projectId = asString(payload.project_id);
              const isUnread = !n.read_at;
              return (
                <li
                  key={n.id}
                  className={`rounded-[10px] border p-4 ${
                    isUnread
                      ? 'border-[var(--accent)] bg-[var(--surface)]'
                      : 'border-[var(--border)] bg-[var(--surface)] opacity-90'
                  }`}
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        {isUnread && <span className="inline-block h-2 w-2 rounded-full bg-[var(--accent)]" aria-label="Unread" />}
                        <p className="text-sm font-medium">{text.title}</p>
                      </div>
                      <p className="mt-1 text-sm text-[var(--text-muted)]">{text.detail}</p>
                      <p className="mt-2 text-xs text-[var(--text-muted)]">{formatDate(n.created_at)}</p>
                      <div className="mt-2 flex flex-wrap gap-3 text-sm">
                        {scanId && (
                          <Link className="underline" to={`/scans/${scanId}`} onClick={() => onMarkRead(n)}>
                            View scan
                          </Link>
                        )}
                        {projectId && (
                          <Link className="underline" to={`/projects/${projectId}`} onClick={() => onMarkRead(n)}>
                            View project
                          </Link>
                        )}
                      </div>
                    </div>
                    <div className="shrink-0">
                      {isUnread ? (
                        <Button
                          type="button"
                          variant="secondary"
                          disabled={markReadMutation.isPending}
                          onClick={() => onMarkRead(n)}
                          aria-label={`Mark notification ${text.title} as read`}
                        >
                          Mark read
                        </Button>
                      ) : (
                        <span className="text-xs text-[var(--text-muted)]">Read</span>
                      )}
                    </div>
                  </div>
                </li>
              );
            })}
          </ul>

          {isApiError(markReadMutation.error) && (
            <div className="text-sm text-[var(--critical)]" role="alert">
              {markReadMutation.error.message || 'Could not mark notification as read.'}
            </div>
          )}
          {isApiError(markAllMutation.error) && (
            <div className="text-sm text-[var(--critical)]" role="alert">
              {markAllMutation.error.message || 'Could not mark all notifications as read.'}
            </div>
          )}

          <div className="flex items-center justify-between gap-3 text-sm">
            <div className="text-[var(--text-muted)]">Page {page} of {totalPages} ({total} total)</div>
            <div className="flex gap-2">
              <Button type="button" variant="secondary" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>Previous</Button>
              <Button type="button" variant="secondary" disabled={page >= totalPages} onClick={() => setPage((p) => Math.min(totalPages, p + 1))}>Next</Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
