export function PhasePlaceholder({ phase, title }: { phase: string; title: string }) {
  return (
    <div className="rounded-[10px] border border-dashed border-[var(--border-control)] bg-[var(--surface)] p-6">
      <p className="text-xs uppercase tracking-[0.15em] text-[var(--accent)]">Not built yet</p>
      <h2 className="mt-2 text-lg font-semibold">{title}</h2>
      <p className="mt-2 text-sm text-[var(--text-muted)]">
        This feature is planned for {phase}. It is intentionally not implemented in the current phase.
      </p>
    </div>
  );
}
