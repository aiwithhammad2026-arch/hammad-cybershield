import { Button } from '../ui/button';

export function SessionLoadError({ onRetry }: { onRetry: () => void }) {
  return (
    <div className="space-y-4" role="alert">
      <p className="text-sm text-[var(--critical)]">
        Unable to load session. Check your connection and try again.
      </p>
      <Button type="button" variant="secondary" onClick={onRetry}>
        Retry
      </Button>
    </div>
  );
}
