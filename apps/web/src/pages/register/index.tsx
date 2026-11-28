import { useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router';
import { register } from '../../api/auth';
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

export function RegisterPage() {
  const { session, isError, refreshSession } = useSession();
  const navigate = useNavigate();
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [acceptTerms, setAcceptTerms] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [isSubmitting, setIsSubmitting] = useState(false);

  const registrationOpen = session?.registration_open === true;

  async function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    setFieldErrors({});
    const nextFieldErrors: Record<string, string> = {};
    const passwordError = validatePassword(password);
    if (passwordError) nextFieldErrors.password = passwordError;
    if (!acceptTerms) nextFieldErrors.terms = 'You must accept the terms to create an account.';
    setFieldErrors(nextFieldErrors);
    if (Object.keys(nextFieldErrors).length > 0) return;

    setIsSubmitting(true);
    try {
      await register({ name, email, password, accept_terms: true });
      await refreshSession();
      navigate('/dashboard', { replace: true });
    } catch (err) {
      if (isApiError(err)) {
        if (err.status === 429) {
          const seconds = err.retryAfter ?? 60;
          setError(`Too many attempts. Try again in ${seconds} second${seconds === 1 ? '' : 's'}.`);
        } else if (err.status === 422) {
          if (Object.keys(err.fields).length > 0) {
            setFieldErrors(err.fields);
          } else {
            setError(err.message || 'Please check your input.');
          }
        } else if (err.status === 409 || err.status === 403) {
          setError(err.message || 'Registration is unavailable.');
        } else {
          setError(err.message || 'Unable to create account.');
        }
      } else {
        setError('Unable to create account.');
      }
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <div>
      <PageHeader title="Create account" description="Create your Hammad CyberShield account." />
      {IS_MOCK ? (
        <div className="space-y-4">
          <p className="text-sm text-[var(--text-muted)]">
            Mock mode is active. No passwords are collected or stored. Use “Enter demo” on the sign-in page.
          </p>
          <div className="mt-6 text-sm">
            <Link to="/login">Back to sign in</Link>
          </div>
        </div>
      ) : isError && !session ? (
        <SessionLoadError onRetry={() => void refreshSession()} />
      ) : !registrationOpen ? (
        <div className="space-y-4">
          <p className="text-sm text-[var(--text-muted)]" role="status">
            Registration is currently closed. Contact the owner to request access.
          </p>
          <div className="mt-6 text-sm">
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
          <Input
            label="Name"
            name="name"
            type="text"
            autoComplete="name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
            disabled={isSubmitting}
            error={fieldErrors.name}
          />
          <Input
            label="Email"
            name="email"
            type="email"
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
            disabled={isSubmitting}
            error={fieldErrors.email}
          />
          <div className="space-y-1">
            <Input
              label="Password"
              name="password"
              type="password"
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              disabled={isSubmitting}
              error={fieldErrors.password}
              aria-describedby="password-rules"
            />
            <p id="password-rules" className="text-xs text-[var(--text-muted)]">
              At least 12 characters, at most 128 characters, and not a common password.
            </p>
          </div>
          <div className="space-y-1">
            <label className="flex min-h-10 items-start gap-2 text-sm">
              <input
                type="checkbox"
                name="accept_terms"
                checked={acceptTerms}
                onChange={(e) => setAcceptTerms(e.target.checked)}
                disabled={isSubmitting}
                className="mt-1"
                aria-describedby={fieldErrors.terms ? 'terms-error' : undefined}
              />
              <span>
                I accept the{' '}
                <Link to="/terms" className="underline">
                  Acceptable Use terms
                </Link>
                .
              </span>
            </label>
            {fieldErrors.terms && (
              <p id="terms-error" className="text-xs text-[var(--critical)]" role="alert">
                {fieldErrors.terms}
              </p>
            )}
          </div>
          <Button type="submit" className="w-full" disabled={isSubmitting}>
            {isSubmitting ? 'Creating account...' : 'Create account'}
          </Button>
          <div className="mt-6 text-sm">
            <Link to="/login">Back to sign in</Link>
          </div>
        </form>
      )}
    </div>
  );
}
