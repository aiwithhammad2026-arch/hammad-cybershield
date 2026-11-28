import { clsx } from 'clsx';
import type { InputHTMLAttributes } from 'react';

type Props = InputHTMLAttributes<HTMLInputElement> & { label: string; error?: string };

export function Input({ label, error, className, id, ...props }: Props) {
  const inputId = id ?? props.name ?? label.toLowerCase().replace(/\s+/g, '-');
  return (
    <label className="flex flex-col gap-1 text-sm" htmlFor={inputId}>
      <span className="font-medium">{label}</span>
      <input
        id={inputId}
        className={clsx(
          'min-h-10 rounded-[6px] border bg-[var(--surface)] px-3 py-2 text-[var(--text)] placeholder:text-[var(--text-muted)]',
          error ? 'border-[var(--critical)]' : 'border-[var(--border-control)]',
          className,
        )}
        {...props}
      />
      {error && <span className="text-xs text-[var(--critical)]">{error}</span>}
    </label>
  );
}
