import { Outlet } from 'react-router';
import { DemoBanner } from '../components/ui/demo-banner';

export function AuthLayout() {
  return (
    <div className="min-h-screen bg-[var(--bg)] text-[var(--text)]">
      <DemoBanner />
      <div className="grid min-h-[calc(100vh-41px)] lg:grid-cols-2">
        <div className="hidden flex-col justify-center border-r border-[var(--border)] bg-[var(--bg-secondary)] p-12 lg:flex">
          <p className="text-sm uppercase tracking-[0.2em] text-[var(--accent)]">Hammad CyberShield</p>
          <h1 className="mt-4 text-4xl font-semibold">Detect. Analyze. Secure.</h1>
          <p className="mt-4 max-w-md text-[var(--text-muted)]">
            Check websites you own for common security weaknesses, see the evidence, and learn how to
            fix them.
          </p>
        </div>
        <div className="flex items-center justify-center p-6">
          <div className="w-full max-w-md rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-6 sm:p-8">
            <Outlet />
          </div>
        </div>
      </div>
    </div>
  );
}
