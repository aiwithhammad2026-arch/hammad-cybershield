import { Button } from './button';

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div role="alert" className="rounded-[10px] border border-[var(--critical)] bg-[var(--surface)] p-6">
      <h2 className="text-base font-semibold text-[var(--critical)]">Something went wrong</h2>
      <p className="mt-2 text-sm text-[var(--text-muted)]">{message}</p>
      {onRetry && (
        <div className="mt-4">
          <Button variant="secondary" onClick={onRetry}>
            Retry
          </Button>
        </div>
      )}
    </div>
  );
}
