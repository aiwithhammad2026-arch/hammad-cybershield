export function EmptyState({ title, description }: { title: string; description: string }) {
  return (
    <div className="rounded-[10px] border border-dashed border-[var(--border-control)] bg-[var(--surface)] p-8 text-center">
      <h2 className="text-base font-semibold">{title}</h2>
      <p className="mt-2 text-sm text-[var(--text-muted)]">{description}</p>
    </div>
  );
}
