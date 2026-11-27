import { Link } from 'react-router';
import { PageHeader } from '../../components/ui/page-header';
import { PhasePlaceholder } from '../../components/ui/phase-placeholder';
import { IS_MOCK } from '../../api/env';

export function ForgotPasswordPage() {
  return (
    <div>
      <PageHeader title="Forgot password" description="Password reset is handled in Phase 4." />
      {IS_MOCK && (
        <p className="mb-4 text-sm text-[var(--text-muted)]">
          Mock mode is active. No passwords or reset tokens are collected.
        </p>
      )}
      <PhasePlaceholder phase="Phase 4" title="Password reset request" />
      <div className="mt-6 text-sm">
        <Link to="/login">Back to sign in</Link>
      </div>
    </div>
  );
}
