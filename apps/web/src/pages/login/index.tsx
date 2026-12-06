import { useState, type FormEvent } from 'react';
import { Link, useLocation } from 'react-router';
import { login } from '../../api/auth';
import { isApiError } from '../../api/client';
import { IS_MOCK } from '../../api/env';
import { Button } from '../../components/ui/button';
import { Input } from '../../components/ui/input';
import { PageHeader } from '../../components/ui/page-header';
import { useSession } from '../../lib/session';
import { SessionLoadError } from '../../components/auth/session-error';

const NEUTRAL_LOGIN_ERROR = 'Invalid email or password.';

export function LoginPage() {
  const { enterDemo, session, isError, refreshSession } = useSession();
  const location = useLocation();
  const notice = typeof (location.state as { notice?: unknown } | null)?.notice === 'string'
    ? ((location.state as { notice?: string }).notice as string)
    : null;

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  async function onEnterDemo() {
    setError(null);
    setIsSubmitting(true);
    try {
      await enterDemo();
    } catch {
      setError('Unable to enter demo mode.');
    } finally {
      setIsSubmitting(false);
    }
  }

  async function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    setIsSubmitting(true);
    try {
      await login({ email, password });
      await refreshSession();
    } catch (err) {
      if (isApiError(err)) {
        if (err.status === 429) {
          const seconds = err.retryAfter ?? 60;
          setError(`Too many attempts. Try again in ${seconds} second${seconds === 1 ? '' : 's'}.`);
        } else if (err.status === 401 && err.code === 'BAD_CREDENTIALS') {
          setError(NEUTRAL_LOGIN_ERROR);
        } else if (err.status >= 500) {
          setError('Unable to sign in. Please try again later.');
        } else {
          setError(err.message || 'Unable to sign in. Please try again.');
        }
      } else {
        setError('Unable to reach the server. Check your connection and try again.');
      }
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <div>
      <PageHeader title="Sign in" description="Access your Hammad CyberShield workspace." />
      {notice ? (
        <p role="status" className="mb-4 rounded-[6px] border border-[var(--success)] bg-[var(--surface-raised)] px-3 py-2 text-sm text-[var(--success)]">
          {notice}
        </p>
      ) : null}
      {IS_MOCK ? (
        <div className="space-y-4">
          <p className="text-sm text-[var(--text-muted)]">
            Mock mode is active. No real authentication is performed and no passwords are collected.
          </p>
          {error && (
            <p role="alert" className="text-sm text-[var(--critical)]">
              {error}
            </p>
          )}
          <Button onClick={() => void onEnterDemo()} disabled={isSubmitting}>
            {isSubmitting ? 'Entering demo...' : 'Enter demo'}
          </Button>
        </div>
      ) : isError && !session ? (
        <SessionLoadError onRetry={() => void refreshSession()} />
      ) : (
        <form className="space-y-4" onSubmit={(e) => void onSubmit(e)} noValidate>
          {error && (
            <p role="alert" className="rounded-[6px] border border-[var(--critical)] bg-[var(--surface-raised)] px-3 py-2 text-sm text-[var(--critical)]">
              {error}
            </p>
          )}
          <Input
            label="Email"
            name="email"
            type="email"
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
            disabled={isSubmitting}
          />
          <Input
            label="Password"
            name="password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
            disabled={isSubmitting}
          />
          <Button type="submit" className="w-full" disabled={isSubmitting}>
            {isSubmitting ? 'Signing in...' : 'Sign in'}
          </Button>
        </form>
      )}
      <div className="mt-6 flex flex-col gap-2 text-sm">
        <Link to="/register">Create account</Link>
        <Link to="/forgot-password">Forgot password</Link>
      </div>
    </div>
  );
}
