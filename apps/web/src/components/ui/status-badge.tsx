import { clsx } from 'clsx';

export function StatusBadge({ status }: { status: string | undefined | null }) {
  const key = (status ?? 'unknown').toLowerCase();
  return (
    <span
      className={clsx(
        'inline-flex items-center rounded-[6px] border px-2 py-1 text-xs font-medium',
        key === 'completed' && 'border-[var(--low)] text-[var(--low)]',
        key === 'failed' && 'border-[var(--critical)] text-[var(--critical)]',
        key === 'running' && 'border-[var(--accent)] text-[var(--accent)]',
        key === 'queued' && 'border-[var(--medium)] text-[var(--medium)]',
        key === 'cancelled' && 'border-[var(--text-muted)] text-[var(--text-muted)]',
        !['completed', 'failed', 'running', 'queued', 'cancelled'].includes(key) &&
          'border-[var(--border-control)] text-[var(--text-muted)]',
      )}
    >
      {key === 'queued' ? 'Queued (waiting for worker)' : key.replace('_', ' ')}
    </span>
  );
}
