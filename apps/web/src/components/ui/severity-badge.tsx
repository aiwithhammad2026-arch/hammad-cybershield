import { clsx } from 'clsx';

const styles: Record<string, string> = {
  critical: 'text-[var(--critical)] border-[var(--critical)]',
  high: 'text-[var(--high)] border-[var(--high)]',
  medium: 'text-[var(--medium)] border-[var(--medium)]',
  low: 'text-[var(--low)] border-[var(--low)]',
  info: 'text-[var(--info)] border-[var(--info)]',
};

export function SeverityBadge({ severity }: { severity: string }) {
  const key = severity.toLowerCase();
  return (
    <span
      className={clsx(
        'inline-flex items-center gap-1 rounded-[6px] border px-2 py-1 text-xs font-medium',
        styles[key] ?? 'text-[var(--text-muted)] border-[var(--border-control)]',
      )}
    >
      <span aria-hidden="true">●</span>
      <span className="capitalize">{key}</span>
    </span>
  );
}
