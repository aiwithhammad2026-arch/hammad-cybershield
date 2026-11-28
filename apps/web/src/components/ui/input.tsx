import { clsx } from 'clsx';
import type { InputHTMLAttributes } from 'react';

type Props = InputHTMLAttributes<HTMLInputElement> & { label: string; error?: string };

export function Input({ label, error, className, id, 'aria-describedby': describedBy, ...props }: Props) {
  const inputId = id ?? props.name ?? label.toLowerCase().replace(/\s+/g, '-');
  const errorId = error ? `${inputId}-error` : undefined;
  const ariaDescribedBy = [describedBy, errorId].filter(Boolean).join(' ') || undefined;
  return (
    <div className="flex flex-col gap-1 text-sm">
      <label className="font-medium" htmlFor={inputId}>
        {label}
      </label>
      <input
        id={inputId}
        aria-invalid={error ? true : undefined}
        aria-describedby={ariaDescribedBy}
        className={clsx(
          'min-h-10 rounded-[6px] border bg-[var(--surface)] px-3 py-2 text-[var(--text)] placeholder:text-[var(--text-muted)]',
          error ? 'border-[var(--critical)]' : 'border-[var(--border-control)]',
          className,
        )}
        {...props}
      />
      {error && (
        <span id={errorId} className="text-xs text-[var(--critical)]" role="status">
          {error}
        </span>
      )}
    </div>
  );
}
