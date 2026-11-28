import { Link, useLocation, useNavigate } from 'react-router';
import { Button } from '../../components/ui/button';
import { PageHeader } from '../../components/ui/page-header';
import { useSession } from '../../lib/session';
import { IS_MOCK } from '../../api/env';

export function LoginPage() {
  const { enterDemo } = useSession();
  const navigate = useNavigate();
  const location = useLocation();
  const from = (location.state as { from?: string } | null)?.from ?? '/dashboard';

  async function onEnterDemo() {
    await enterDemo();
    navigate(from, { replace: true });
  }

  return (
    <div>
      <PageHeader title="Sign in" description="Access your Hammad CyberShield workspace." />
      {IS_MOCK ? (
        <div className="space-y-4">
          <p className="text-sm text-[var(--text-muted)]">
            Mock mode is active. No real authentication is performed and no passwords are collected.
          </p>
          <Button onClick={() => void onEnterDemo()}>Enter demo</Button>
        </div>
      ) : (
        <div className="space-y-4">
          <p className="text-sm text-[var(--text-muted)]">
            Real authentication will be implemented in Phase 4. This build is not using mock mode.
          </p>
          <Button disabled>Sign in (Phase 4)</Button>
        </div>
      )}
      <div className="mt-6 flex flex-col gap-2 text-sm">
        <Link to="/register">Create account</Link>
        <Link to="/forgot-password">Forgot password</Link>
      </div>
    </div>
  );
}
