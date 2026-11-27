import { clsx } from 'clsx';
import { forwardRef, type ButtonHTMLAttributes } from 'react';

type Props = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger';
};

export const Button = forwardRef<HTMLButtonElement, Props>(
  ({ variant = 'primary', className, ...props }, ref) => {
    return (
      <button
        ref={ref}
        className={clsx(
          'inline-flex min-h-10 items-center justify-center gap-2 rounded-[6px] px-4 py-2 text-sm font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-60',
          variant === 'primary' && 'bg-[var(--accent)] text-[var(--on-accent)] hover:bg-[var(--accent-hover)]',
          variant === 'secondary' && 'border border-[var(--border-control)] bg-transparent text-[var(--text)] hover:bg-[var(--surface-raised)]',
          variant === 'ghost' && 'bg-transparent text-[var(--text)] hover:bg-[var(--surface-raised)]',
          variant === 'danger' && 'bg-[var(--critical)] text-white hover:opacity-90',
          className,
        )}
        {...props}
      />
    );
  },
);

Button.displayName = 'Button';
