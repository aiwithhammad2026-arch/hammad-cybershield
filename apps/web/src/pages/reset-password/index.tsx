import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router';
import { resetPassword } from '../../api/auth';
import { isApiError } from '../../api/client';
import { IS_MOCK } from '../../api/env';
import { Button } from '../../components/ui/button';
import { Input } from '../../components/ui/input';
import { PageHeader } from '../../components/ui/page-header';
import { useSession } from '../../lib/session';
import { SessionLoadError } from '../../components/auth/session-error';

function validatePassword(password: string): string | null {
  if (password.length < 12) return 'Password must be at least 12 characters.';
  if (password.length > 128) return 'Password must be at most 128 characters.';
  return null;
}

export function ResetPasswordPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { session, isError, refreshSession } = useSession();
  const capturedToken = useRef<string | null>(null);
  const [tokenReady, setTokenReady] = useState(false);
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [success, setSuccess] = useState(false);

  useEffect(() => {
    if (capturedToken.current !== null) return;
    const token = searchParams.get('token');
    capturedToken.current = token ?? '';
    setTokenReady(true);
    if (token) {
      navigate('/reset-password', { replace: true });
    }
  }, [navigate, searchParams]);

  const token = capturedToken.current ?? '';
  const hasToken = token.length > 0;

  async function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    setFieldError(null);

    const pwError = validatePassword(password);
    if (pwError) {
      setFieldError(pwError);
      return;
    }
    if (password !== confirmPassword) {
      setFieldError('Passwords do not match.');
      return;
    }
    if (!hasToken) {
      setError('This reset link is invalid or has expired. Request a new password reset.');
      return;
    }

    setIsSubmitting(true);
    try {
      await resetPassword({ token, password });
      await refreshSession();
      setSuccess(true);
    } catch (err) {
      if (isApiError(err)) {
        if (err.status === 400) {
          setError('This reset link is invalid or has expired. Request a new password reset.');
        } else if (err.status === 422) {
          const fieldMsg = err.fields.password ?? err.fields.new_password ?? err.fields.token;
          setFieldError(fieldMsg ?? err.message ?? 'Please check your password.');
        } else if (err.status === 429) {
          const seconds = err.retryAfter ?? 60;
          setError(`Too many attempts. Try again in ${seconds} second${seconds === 1 ? '' : 's'}.`);
        } else {
          setError(err.message || 'Unable to reset password.');
        }
      } else {
        setError('Unable to reset password.');
      }
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <div>
      <PageHeader title="Reset password" description="Choose a new password for your account." />

      {IS_MOCK ? (
        <div className="space-y-4">
          <p className="text-sm text-[var(--text-muted)]">
            Mock mode is active. No passwords or reset tokens are collected.
          </p>
          <div className="mt-6 text-sm">
            <Link to="/login">Back to sign in</Link>
          </div>
        </div>
      ) : isError && !session ? (
        <SessionLoadError onRetry={() => void refreshSession()} />
      ) : success ? (
        <div className="space-y-4" role="status">
          <p className="text-sm text-[var(--text-muted)]">Your password has been reset. You can sign in with your new password.</p>
          <Link to="/login" className="inline-flex min-h-10 items-center justify-center rounded-[6px] bg-[var(--accent)] px-4 py-2 text-sm font-medium text-[var(--on-accent)]">
            Go to sign in
          </Link>
        </div>
      ) : !tokenReady ? (
        <p className="text-sm text-[var(--text-muted)]">Loading…</p>
      ) : !hasToken ? (
        <div className="space-y-4">
          <p role="alert" className="text-sm text-[var(--critical)]">
            This reset link is invalid or has expired. Request a new password reset.
          </p>
          <div className="flex flex-col gap-2 text-sm">
            <Link to="/forgot-password">Request a new reset link</Link>
            <Link to="/login">Back to sign in</Link>
          </div>
        </div>
      ) : (
        <form className="space-y-4" onSubmit={(e) => void onSubmit(e)} noValidate>
          {error && (
            <p role="alert" className="rounded-[6px] border border-[var(--critical)] bg-[var(--surface-raised)] px-3 py-2 text-sm text-[var(--critical)]">
              {error}
            </p>
          )}
          <div className="space-y-1">
            <Input
              label="New password"
              name="new-password"
              type="password"
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              disabled={isSubmitting}
              error={fieldError ?? undefined}
              aria-describedby="reset-password-rules"
            />
            <p id="reset-password-rules" className="text-xs text-[var(--text-muted)]">
              At least 12 characters, at most 128 characters, and not a common password.
            </p>
          </div>
          <Input
            label="Confirm new password"
            name="confirm-password"
            type="password"
            autoComplete="new-password"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            required
            disabled={isSubmitting}
          />
          <Button type="submit" className="w-full" disabled={isSubmitting}>
            {isSubmitting ? 'Resetting password...' : 'Reset password'}
          </Button>
          <div className="mt-6 text-sm">
            <Link to="/login">Back to sign in</Link>
          </div>
        </form>
      )}
    </div>
  );
}
