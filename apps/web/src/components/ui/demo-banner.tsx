import { IS_MOCK } from '../../api/env';

export function DemoBanner() {
  if (!IS_MOCK) return null;
  return (
    <div className="border-b border-[var(--border)] bg-[var(--bg-secondary)] px-4 py-2 text-center text-xs text-[var(--text-muted)]">
      <strong className="text-[var(--text)]">Demo data</strong> — This is simulated mock mode, not real
      scanning or real security protection.
    </div>
  );
}
