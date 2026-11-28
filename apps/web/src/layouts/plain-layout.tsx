import { Outlet } from 'react-router';
import { DemoBanner } from '../components/ui/demo-banner';

export function PlainLayout() {
  return (
    <div className="min-h-screen bg-[var(--bg)] text-[var(--text)]">
      <DemoBanner />
      <main className="mx-auto max-w-3xl px-6 py-16">
        <Outlet />
      </main>
    </div>
  );
}
