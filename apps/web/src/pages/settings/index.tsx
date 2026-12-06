import { useCallback, useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router';
import { ApiError, isApiError, setCsrfToken } from '../../api/client';
import {
  changePassword,
  deleteMe,
  getMe,
  listSessions,
  revokeSession,
  updateMe,
  type MeResponse,
  type MeUpdateRequest,
} from '../../api/me';
import { Button } from '../../components/ui/button';
import { ConfirmDialog } from '../../components/ui/confirm-dialog';
import { EmptyState } from '../../components/ui/empty-state';
import { ErrorState } from '../../components/ui/error-state';
import { Input } from '../../components/ui/input';
import { LoadingSkeleton } from '../../components/ui/loading-skeleton';
import { PageHeader } from '../../components/ui/page-header';
import { applyTheme, type ThemePreference } from '../../lib/theme';
import { useSession } from '../../lib/session';

type ProfileForm = {
  name: string;
  theme: ThemePreference;
  notify_scan: boolean;
  notify_findings: boolean;
};

const DELETE_CONFIRM_WORD = 'DELETE';

function isTheme(value: string): value is ThemePreference {
  return value === 'dark' || value === 'light' || value === 'system';
}

function toProfileForm(me: MeResponse): ProfileForm {
  return {
    name: me.name,
    theme: isTheme(me.theme) ? me.theme : 'dark',
    notify_scan: me.notify_scan,
    notify_findings: me.notify_findings,
  };
}

function formatWhen(value: string): string {
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString();
}

function cleanApiMessage(msg: string): string {
  return msg.replace(/^Value error,\s*/i, '');
}

function cleanFieldErrors(fields: Record<string, string> | undefined): Record<string, string> {
  if (!fields) return {};
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(fields)) out[k] = cleanApiMessage(v);
  return out;
}

function messageFor(err: unknown, fallback: string): string {
  if (isApiError(err)) return cleanApiMessage(err.message || fallback);
  return fallback;
}

export function SettingsPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { refreshSession } = useSession();

  const [profile, setProfile] = useState<ProfileForm | null>(null);
  const [profileMsg, setProfileMsg] = useState('');
  const [profileErr, setProfileErr] = useState('');
  const [profileFieldErrs, setProfileFieldErrs] = useState<Record<string, string>>({});

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwMsg, setPwMsg] = useState('');
  const [pwErr, setPwErr] = useState('');
  const [pwFieldErrs, setPwFieldErrs] = useState<Record<string, string>>({});

  const [revokeTarget, setRevokeTarget] = useState<{ id: string; label: string; current: boolean } | null>(null);
  const [sessionMsg, setSessionMsg] = useState('');
  const [sessionErr, setSessionErr] = useState('');

  const [deletePassword, setDeletePassword] = useState('');
  const [deleteConfirm, setDeleteConfirm] = useState('');
  const [deleteErr, setDeleteErr] = useState('');
  const [deleteMsg, setDeleteMsg] = useState('');

  const forceSignedOut = useCallback(async (notice?: string) => {
    setCsrfToken('');
    // Make sign-out immediate in UI, then confirm with server.
    qc.setQueryData(['session'], { user: null, csrf_token: '', registration_open: false, email_enabled: false });
    qc.removeQueries({ predicate: (q) => (Array.isArray(q.queryKey) ? q.queryKey[0] !== 'session' : true) });
    try {
      await refreshSession();
    } catch {
      // keep local signed-out state
    }
    navigate('/login', { replace: true, state: notice ? { notice } : undefined });
  }, [navigate, qc, refreshSession]);

  const onAuthError = useCallback((err: unknown): boolean => {
    if (isApiError(err) && err.status === 401 && err.code !== 'BAD_CREDENTIALS') {
      void forceSignedOut();
      return true;
    }
    return false;
  }, [forceSignedOut]);

  const meQuery = useQuery({
    queryKey: ['me'],
    queryFn: getMe,
  });

  const sessionsQuery = useQuery({
    queryKey: ['me', 'sessions'],
    queryFn: listSessions,
  });

  useEffect(() => {
    if (meQuery.data) setProfile(toProfileForm(meQuery.data));
  }, [meQuery.data]);

  useEffect(() => {
    if (meQuery.error && onAuthError(meQuery.error)) return;
  }, [meQuery.error, onAuthError]);

  useEffect(() => {
    if (sessionsQuery.error && onAuthError(sessionsQuery.error)) return;
  }, [sessionsQuery.error, onAuthError]);

  const profileChanged = useMemo(() => {
    if (!profile || !meQuery.data) return false;
    const base = toProfileForm(meQuery.data);
    return (
      profile.name !== base.name ||
      profile.theme !== base.theme ||
      profile.notify_scan !== base.notify_scan ||
      profile.notify_findings !== base.notify_findings
    );
  }, [profile, meQuery.data]);

  const saveProfile = useMutation({
    mutationFn: async () => {
      if (!profile || !meQuery.data) throw new Error('Profile not loaded');
      const base = toProfileForm(meQuery.data);
      const body: MeUpdateRequest = {};
      if (profile.name !== base.name) body.name = profile.name;
      if (profile.theme !== base.theme) body.theme = profile.theme;
      if (profile.notify_scan !== base.notify_scan) body.notify_scan = profile.notify_scan;
      if (profile.notify_findings !== base.notify_findings) body.notify_findings = profile.notify_findings;
      return updateMe(body);
    },
    onSuccess: (data) => {
      setProfileFieldErrs({});
      setProfileErr('');
      setProfileMsg('Profile saved.');
      setProfile(toProfileForm(data));
      qc.setQueryData(['me'], data);
      applyTheme(isTheme(data.theme) ? data.theme : 'dark');
      void refreshSession();
    },
    onError: (err) => {
      if (onAuthError(err)) return;
      setProfileMsg('');
      if (isApiError(err) && err.status === 422) {
        setProfileFieldErrs(cleanFieldErrors(err.fields));
        setProfileErr(cleanApiMessage(err.message || 'Please check the highlighted fields.'));
        return;
      }
      setProfileErr(messageFor(err, 'Could not save profile.'));
    },
  });

  const pwMutation = useMutation({
    mutationFn: async () => {
      setPwFieldErrs({});
      setPwErr('');
      setPwMsg('');
      if (!currentPassword || !newPassword || !confirmPassword) {
        const e = new ApiError({
          status: 422,
          code: 'VALIDATION_ERROR',
          message: 'Please fill in all password fields.',
          fields: {
            current_password: !currentPassword ? 'Current password is required.' : '',
            new_password: !newPassword ? 'New password is required.' : '',
            confirm_password: !confirmPassword ? 'Please confirm the new password.' : '',
          },
        });
        throw e;
      }
      if (newPassword !== confirmPassword) {
        throw new ApiError({
          status: 422,
          code: 'VALIDATION_ERROR',
          message: 'Passwords do not match.',
          fields: { confirm_password: 'Passwords do not match.' },
        });
      }
      return changePassword({ current_password: currentPassword, new_password: newPassword });
    },
    onSuccess: async () => {
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setPwFieldErrs({});
      setPwErr('');
      // Password change rotates the CSRF token for the current session; refetch session.
      await refreshSession();
      setPwMsg('Password changed. Other sessions were signed out.');
    },
    onError: (err) => {
      if (onAuthError(err)) return;
      setPwMsg('');
      if (isApiError(err)) {
        if (err.status === 401) {
          setPwFieldErrs({ current_password: 'Current password is incorrect.' });
          setPwErr('Current password is incorrect.');
          return;
        }
        if (err.status === 429) {
          const mins = err.retryAfter ? Math.max(1, Math.ceil(err.retryAfter / 60)) : null;
          setPwErr(
            mins
              ? `Too many attempts. Try again in about ${mins} minute${mins === 1 ? '' : 's'}.`
              : 'Too many attempts. Try again later.',
          );
          return;
        }
        if (err.status === 422) {
          const fields = cleanFieldErrors(err.fields);
          setPwFieldErrs(fields);
          setPwErr(cleanApiMessage(err.message || 'Please check the password requirements.'));
          return;
        }
        setPwErr(messageFor(err, 'Could not change password.'));
        return;
      }
      setPwErr('Could not change password.');
    },
  });

  const revokeMutation = useMutation({
    mutationFn: async (target: { id: string; current: boolean }) => revokeSession(target.id),
    onSuccess: async (_data, target) => {
      setSessionErr('');
      setSessionMsg(target.current ? '' : 'Session revoked.');
      setRevokeTarget(null);
      if (target.current) {
        await forceSignedOut();
        return;
      }
      await qc.invalidateQueries({ queryKey: ['me', 'sessions'] });
    },
    onError: (err) => {
      if (onAuthError(err)) return;
      setSessionMsg('');
      setSessionErr(messageFor(err, 'Could not revoke session.'));
    },
  });

  const deleteMutation = useMutation({
    mutationFn: async () => {
      setDeleteErr('');
      setDeleteMsg('');
      if (!deletePassword) {
        throw new ApiError({
          status: 422,
          code: 'VALIDATION_ERROR',
          message: 'Password is required.',
          fields: { password: 'Password is required.' },
        });
      }
      if (deleteConfirm !== DELETE_CONFIRM_WORD) {
        throw new ApiError({
          status: 422,
          code: 'VALIDATION_ERROR',
          message: `Type ${DELETE_CONFIRM_WORD} to confirm.`,
          fields: { confirm: `Type ${DELETE_CONFIRM_WORD} to confirm.` },
        });
      }
      return deleteMe({ password: deletePassword });
    },
    onSuccess: async () => {
      await forceSignedOut('Your account was deleted.');
    },
    onError: (err) => {
      if (onAuthError(err)) return;
      setDeleteMsg('');
      if (isApiError(err)) {
        if (err.status === 401) {
          setDeleteErr('Password is incorrect.');
          return;
        }
        if (err.status === 409) {
          setDeleteErr('A scan is queued or running. Cancel it or wait for it to finish, then try again.');
          return;
        }
        if (err.status === 429) {
          const mins = err.retryAfter ? Math.max(1, Math.ceil(err.retryAfter / 60)) : null;
          setDeleteErr(
            mins
              ? `Too many attempts. Try again in about ${mins} minute${mins === 1 ? '' : 's'}.`
              : 'Too many attempts. Try again later.',
          );
          return;
        }
        if (err.status === 422) {
          setDeleteErr(err.message || 'Please check the form.');
          return;
        }
      }
      setDeleteErr(messageFor(err, 'Could not delete account.'));
    },
  });

  const loading = meQuery.isLoading || sessionsQuery.isLoading;
  const loadErr = (meQuery.error && !isApiError(meQuery.error)) || (sessionsQuery.error && !isApiError(sessionsQuery.error));

  if (loading && !profile) {
    return (
      <div>
        <PageHeader title="Settings" description="Profile, appearance, and account preferences." />
        <LoadingSkeleton lines={8} />
      </div>
    );
  }

  if (loadErr) {
    return (
      <div>
        <PageHeader title="Settings" description="Profile, appearance, and account preferences." />
        <ErrorState message="Could not load settings." onRetry={() => { void meQuery.refetch(); void sessionsQuery.refetch(); }} />
      </div>
    );
  }

  const sessions = sessionsQuery.data?.items ?? [];

  return (
    <div>
      <PageHeader title="Settings" description="Profile, appearance, and account preferences." />

      <div className="space-y-6">
        {/* Profile */}
        <section className="rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-4 sm:p-6" aria-labelledby="profile-heading">
          <h2 id="profile-heading" className="text-base font-semibold text-[var(--text)]">Profile</h2>
          <p className="mt-1 text-sm text-[var(--text-muted)]">Update your name, appearance, and in-app notification preferences.</p>

          {profile ? (
            <form
              className="mt-4 space-y-4"
              noValidate
              onSubmit={(e) => {
                e.preventDefault();
                setProfileMsg('');
                setProfileErr('');
                setProfileFieldErrs({});
                if (!profileChanged) {
                  setProfileMsg('No changes to save.');
                  return;
                }
                saveProfile.mutate();
              }}
            >
              <Input
                label="Name"
                name="name"
                value={profile.name}
                onChange={(e) => setProfile((p) => (p ? { ...p, name: e.target.value } : p))}
                error={profileFieldErrs.name}
                maxLength={100}
                autoComplete="name"
              />

              <div>
                <label htmlFor="theme" className="mb-1 block text-sm font-medium text-[var(--text)]">Theme</label>
                <select
                  id="theme"
                  name="theme"
                  className="w-full rounded-[6px] border border-[var(--border-control)] bg-[var(--surface)] px-3 py-2 text-sm text-[var(--text)] focus-visible:outline focus-visible:outline-2 focus-visible:outline-[var(--accent)]"
                  value={profile.theme}
                  onChange={(e) => {
                    const next = e.target.value;
                    if (!isTheme(next)) return;
                    setProfile((p) => (p ? { ...p, theme: next } : p));
                    applyTheme(next); // apply immediately
                  }}
                >
                  <option value="dark">Dark</option>
                  <option value="light">Light</option>
                  <option value="system">System</option>
                </select>
                {profileFieldErrs.theme ? <p role="alert" className="mt-1 text-sm text-[var(--critical)]">{profileFieldErrs.theme}</p> : null}
              </div>

              <fieldset className="space-y-3">
                <legend className="text-sm font-medium text-[var(--text)]">In-app notifications</legend>
                <p className="text-sm text-[var(--text-muted)]">Email notifications are not available yet.</p>
                <label className="flex items-center gap-3 text-sm text-[var(--text)]">
                  <input
                    type="checkbox"
                    checked={profile.notify_scan}
                    onChange={(e) => setProfile((p) => (p ? { ...p, notify_scan: e.target.checked } : p))}
                  />
                  <span>Scan status updates (in-app)</span>
                </label>
                <label className="flex items-center gap-3 text-sm text-[var(--text)]">
                  <input
                    type="checkbox"
                    checked={profile.notify_findings}
                    onChange={(e) => setProfile((p) => (p ? { ...p, notify_findings: e.target.checked } : p))}
                  />
                  <span>New findings (in-app)</span>
                </label>
              </fieldset>

              <div aria-live="polite" className="min-h-5">
                {profileMsg ? <p role="status" className="text-sm text-[var(--success)]">{profileMsg}</p> : null}
                {profileErr ? <p role="alert" className="text-sm text-[var(--critical)]">{profileErr}</p> : null}
              </div>

              <div>
                <Button type="submit" disabled={saveProfile.isPending}>
                  {saveProfile.isPending ? 'Saving...' : 'Save profile'}
                </Button>
              </div>
            </form>
          ) : null}
        </section>

        {/* Password */}
        <section className="rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-4 sm:p-6" aria-labelledby="password-heading">
          <h2 id="password-heading" className="text-base font-semibold text-[var(--text)]">Password</h2>
          <p className="mt-1 text-sm text-[var(--text-muted)]">Change your password. Other sessions will be signed out.</p>

          <form
            className="mt-4 space-y-4"
            noValidate
            onSubmit={(e) => {
              e.preventDefault();
              pwMutation.mutate();
            }}
          >
            <Input
              label="Current password"
              name="current_password"
              type="password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              error={pwFieldErrs.current_password}
              autoComplete="current-password"
            />
            <Input
              label="New password"
              name="new_password"
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              error={pwFieldErrs.new_password}
              autoComplete="new-password"
            />
            <Input
              label="Confirm new password"
              name="confirm_password"
              type="password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              error={pwFieldErrs.confirm_password}
              autoComplete="new-password"
            />

            <div aria-live="polite" className="min-h-5">
              {pwMsg ? <p role="status" className="text-sm text-[var(--success)]">{pwMsg}</p> : null}
              {pwErr ? <p role="alert" className="text-sm text-[var(--critical)]">{pwErr}</p> : null}
            </div>

            <div>
              <Button type="submit" disabled={pwMutation.isPending}>
                {pwMutation.isPending ? 'Changing password...' : 'Change password'}
              </Button>
            </div>
          </form>
        </section>

        {/* Sessions */}
        <section className="rounded-[10px] border border-[var(--border)] bg-[var(--surface)] p-4 sm:p-6" aria-labelledby="sessions-heading">
          <h2 id="sessions-heading" className="text-base font-semibold text-[var(--text)]">Sessions</h2>
          <p className="mt-1 text-sm text-[var(--text-muted)]">Manage devices signed in to your account.</p>

          <div aria-live="polite" className="mt-3 min-h-5">
            {sessionMsg ? <p role="status" className="text-sm text-[var(--success)]">{sessionMsg}</p> : null}
            {sessionErr ? <p role="alert" className="text-sm text-[var(--critical)]">{sessionErr}</p> : null}
          </div>

          {sessions.length === 0 ? (
            <div className="mt-4">
              <EmptyState title="No sessions" description="No active sessions found." />
            </div>
          ) : (
            <ul className="mt-4 space-y-3">
              {sessions.map((s) => (
                <li key={s.id} className="rounded-[8px] border border-[var(--border)] bg-[var(--surface-raised)] p-3 sm:p-4">
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <p className="text-sm font-medium text-[var(--text)]">
                          {s.current ? 'This device' : 'Signed-in device'}
                        </p>
                        {s.current ? (
                          <span className="rounded-full border border-[var(--accent)] px-2 py-0.5 text-xs text-[var(--accent)]">
                            This device
                          </span>
                        ) : null}
                      </div>
                      <p className="mt-1 break-words text-sm text-[var(--text-muted)]">
                        {s.user_agent || 'Unknown device'}
                      </p>
                      <dl className="mt-2 grid gap-1 text-xs text-[var(--text-muted)] sm:grid-cols-3">
                        <div><dt className="inline font-medium text-[var(--text)]">Created: </dt><dd className="inline">{formatWhen(s.created_at)}</dd></div>
                        <div><dt className="inline font-medium text-[var(--text)]">Last seen: </dt><dd className="inline">{formatWhen(s.last_seen_at)}</dd></div>
                        <div><dt className="inline font-medium text-[var(--text)]">Expires: </dt><dd className="inline">{formatWhen(s.expires_at)}</dd></div>
                      </dl>
                    </div>
                    <div className="shrink-0">
                      <Button
                        type="button"
                        variant="secondary"
                        onClick={() => {
                          setSessionMsg('');
                          setSessionErr('');
                          setRevokeTarget({
                            id: s.id,
                            current: s.current,
                            label: s.user_agent || (s.current ? 'this device' : 'this session'),
                          });
                        }}
                      >
                        {s.current ? 'Sign out this device' : 'Revoke'}
                      </Button>
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>

        {/* Danger zone */}
        <section className="rounded-[10px] border border-[var(--critical)] bg-[var(--surface)] p-4 sm:p-6" aria-labelledby="danger-heading">
          <h2 id="danger-heading" className="text-base font-semibold text-[var(--critical)]">Danger zone</h2>
          <p className="mt-1 text-sm text-[var(--text-muted)]">
            Deleting your account permanently removes your account, projects, scans, findings, reports and PDF files,
            notifications, and sessions. This cannot be undone.
          </p>

          <form
            className="mt-4 space-y-4"
            noValidate
            onSubmit={(e) => {
              e.preventDefault();
              deleteMutation.mutate();
            }}
          >
            <Input
              label="Password"
              name="delete_password"
              type="password"
              value={deletePassword}
              onChange={(e) => setDeletePassword(e.target.value)}
              autoComplete="current-password"
            />
            <Input
              label={`Type ${DELETE_CONFIRM_WORD} to confirm`}
              name="delete_confirm"
              value={deleteConfirm}
              onChange={(e) => setDeleteConfirm(e.target.value)}
              placeholder={DELETE_CONFIRM_WORD}
              autoComplete="off"
            />

            <div aria-live="polite" className="min-h-5">
              {deleteMsg ? <p role="status" className="text-sm text-[var(--success)]">{deleteMsg}</p> : null}
              {deleteErr ? <p role="alert" className="text-sm text-[var(--critical)]">{deleteErr}</p> : null}
            </div>

            <div>
              <Button type="submit" variant="danger" disabled={deleteMutation.isPending}>
                {deleteMutation.isPending ? 'Deleting account...' : 'Delete account'}
              </Button>
            </div>
          </form>
        </section>
      </div>

      {revokeTarget ? (
        <ConfirmDialog
          title={revokeTarget.current ? 'Sign out this device?' : 'Revoke session?'}
          description={
            revokeTarget.current
              ? 'This will sign you out on this device. You will need to sign in again.'
              : `This will sign out "${revokeTarget.label}".`
          }
          confirmLabel={revokeTarget.current ? 'Sign out' : 'Revoke session'}
          pending={revokeMutation.isPending}
          onCancel={() => { if (!revokeMutation.isPending) setRevokeTarget(null); }}
          onConfirm={() => revokeMutation.mutate(revokeTarget)}
        />
      ) : null}
    </div>
  );
}
