import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { forgotPassword } from '../../api/auth';
import { isApiError } from '../../api/client';
import { IS_MOCK } from '../../api/env';
import { Button } from '../../components/ui/button';
import { Input } from '../../components/ui/input';
import { PageHeader } from '../../components/ui/page-header';
import { useSession } from '../../lib/session';
import { SessionLoadError } from '../../components/auth/session-error';

export function ForgotPasswordPage() {
  const { session, isError, refreshSession } = useSession();
  const [email, setEmail] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitted, setSubmitted] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const emailEnabled = session?.email_enabled === true;
  const commandEmail = email.trim() || 'you@example.com';
  const resetCommand = `uv run python -m app.cli reset-link --email ${commandEmail}`;

  async function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);

    if (!emailEnabled) {
      setSubmitted(true);
      return;
    }

    setIsSubmitting(true);
    try {
      await forgotPassword({ email });
      setSubmitted(true);
    } catch (err) {
      if (isApiError(err) && err.status === 429) {
        const seconds = err.retryAfter ?? 60;
        setError(`Too many attempts. Try again in ${seconds} second${seconds === 1 ? '' : 's'}.`);
      } else if (isApiError(err)) {
        setError(err.message || 'Unable to process request.');
      } else {
        setError('Unable to process request.');
      }
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <div>
      <PageHeader
        title="Forgot password"
        description="Request a password reset link for your account."
      />

      {IS_MOCK && (
        <p className="mb-4 text-sm text-[var(--text-muted)]">
          Mock mode is active. No passwords or reset tokens are collected.
        </p>
      )}

      {!IS_MOCK && isError && !session ? (
        <SessionLoadError onRetry={() => void refreshSession()} />
      ) : !emailEnabled ? (
        <div className="space-y-4">
          <p className="text-sm text-[var(--text-muted)]" role="status">
            Email delivery is not configured in this environment. Use the CLI command below to generate a reset link.
          </p>
          <label className="flex flex-col gap-1 text-sm" htmlFor="reset-email">
            <span className="font-medium">Email</span>
            <input
              id="reset-email"
              name="email"
              type="email"
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="min-h-10 rounded-[6px] border border-[var(--border-control)] bg-[var(--surface)] px-3 py-2 text-[var(--text)]"
              placeholder="you@example.com"
            />
          </label>
          <div className="rounded-[6px] border border-[var(--border)] bg-[var(--surface-raised)] p-3">
            <p className="mb-2 text-xs font-medium text-[var(--text-muted)]">Reset-link command</p>
            <pre className="overflow-x-auto whitespace-pre-wrap break-all text-xs text-[var(--text)]"><code>{resetCommand}</code></pre>
          </div>
          <p className="text-xs text-[var(--text-muted)]">
            Run this command in the API environment. Do not share the generated link.
          </p>
        </div>
      ) : submitted ? (
        <p role="status" className="text-sm text-[var(--text-muted)]">
          If an account exists for that email address, a reset link has been sent.
        </p>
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
          <Button type="submit" className="w-full" disabled={isSubmitting}>
            {isSubmitting ? 'Sending...' : 'Send reset link'}
          </Button>
        </form>
      )}

      <div className="mt-6 text-sm">
        <Link to="/login">Back to sign in</Link>
      </div>
    </div>
  );
}
