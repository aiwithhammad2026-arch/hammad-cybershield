import { Link } from 'react-router';
import { PageHeader } from '../../components/ui/page-header';
import { PhasePlaceholder } from '../../components/ui/phase-placeholder';
import { IS_MOCK } from '../../api/env';

export function RegisterPage() {
  return (
    <div>
      <PageHeader title="Create account" description="Registration is handled in Phase 4." />
      {IS_MOCK ? (
        <p className="mb-4 text-sm text-[var(--text-muted)]">
          Mock mode is active. No passwords are collected or stored. Use “Enter demo” on the sign-in page.
        </p>
      ) : null}
      <PhasePlaceholder phase="Phase 4" title="Account registration" />
      <div className="mt-6 text-sm">
        <Link to="/login">Back to sign in</Link>
      </div>
    </div>
  );
}
