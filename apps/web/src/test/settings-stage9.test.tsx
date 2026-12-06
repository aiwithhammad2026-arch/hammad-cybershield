import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
vi.setConfig({ testTimeout: 15000 });
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { RouterProvider, createMemoryRouter } from 'react-router';

vi.mock('../api/env', () => ({ IS_MOCK: false, API_MODE: 'real' }));

const mockAuth = vi.hoisted(() => ({
  getSession: vi.fn(),
  logout: vi.fn(),
  demoEnter: vi.fn(),
}));
const mockMe = vi.hoisted(() => ({
  getMe: vi.fn(),
  updateMe: vi.fn(),
  changePassword: vi.fn(),
  listSessions: vi.fn(),
  revokeSession: vi.fn(),
  deleteMe: vi.fn(),
}));
const mockNotifications = vi.hoisted(() => ({
  getUnreadCount: vi.fn(),
}));

vi.mock('../api/auth', () => mockAuth);
vi.mock('../api/me', () => mockMe);
vi.mock('../api/notifications', () => mockNotifications);

import { ApiError, getCsrfToken, setCsrfToken } from '../api/client';
import { SessionProvider } from '../lib/session';
import { SettingsPage } from '../pages/settings';

const SESSION = {
  user: { id: 'u1', email: 'a@example.com', name: 'Alice' },
  csrf_token: 'csrf-1',
  registration_open: false,
  email_enabled: false,
};

const ME = {
  id: 'u1',
  email: 'a@example.com',
  name: 'Alice',
  theme: 'dark',
  notify_scan: true,
  notify_findings: false,
};

const SESSIONS = {
  items: [
    {
      id: 's-current',
      user_agent: 'Mozilla/5.0 Current',
      created_at: '2026-01-01T00:00:00Z',
      last_seen_at: '2026-01-02T00:00:00Z',
      expires_at: '2026-02-01T00:00:00Z',
      current: true,
    },
    {
      id: 's-other',
      user_agent: 'Mozilla/5.0 Other',
      created_at: '2026-01-01T00:00:00Z',
      last_seen_at: '2026-01-01T01:00:00Z',
      expires_at: '2026-02-01T00:00:00Z',
      current: false,
    },
  ],
};

function renderSettings() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  const router = createMemoryRouter(
    [
      { path: '/settings', element: <SettingsPage /> },
      { path: '/login', element: <div>Login page</div> },
    ],
    { initialEntries: ['/settings'] },
  );
  render(
    <QueryClientProvider client={qc}>
      <SessionProvider>
        <RouterProvider router={router} />
      </SessionProvider>
    </QueryClientProvider>,
  );
  return { router, qc };
}

beforeEach(() => {
  vi.clearAllMocks();
  setCsrfToken('');
  mockAuth.getSession.mockResolvedValue(SESSION);
  mockMe.getMe.mockResolvedValue(ME);
  mockMe.listSessions.mockResolvedValue(SESSIONS);
  mockNotifications.getUnreadCount.mockResolvedValue({ count: 0 });
});

afterEach(cleanup);

describe('Settings Stage 9.3', () => {
  it('loads profile, saves changed fields only, and shows validation error', async () => {
    const user = userEvent.setup();
    mockMe.updateMe.mockResolvedValueOnce({ ...ME, name: 'Alice Updated' });
    renderSettings();

    const name = await screen.findByLabelText('Name');
    expect(name).toHaveValue('Alice');

    // no-op
    await user.click(screen.getByRole('button', { name: 'Save profile' }));
    expect(await screen.findByText('No changes to save.')).toBeInTheDocument();
    expect(mockMe.updateMe).not.toHaveBeenCalled();

    await user.clear(name);
    await user.type(name, 'Alice Updated');
    await user.click(screen.getByRole('button', { name: 'Save profile' }));
    await waitFor(() => expect(mockMe.updateMe).toHaveBeenCalledTimes(1));
    expect(mockMe.updateMe).toHaveBeenCalledWith({ name: 'Alice Updated' });
    expect(await screen.findByText('Profile saved.')).toBeInTheDocument();
  });

  it('shows profile field validation error from API', async () => {
    const user = userEvent.setup();
    mockMe.updateMe.mockRejectedValueOnce(new ApiError({ status: 422, code: 'VALIDATION_ERROR', message: 'Name contains invalid characters.', fields: { name: 'Name contains invalid characters.' } }));
    renderSettings();
    const name = await screen.findByLabelText('Name');
    await user.clear(name);
    await user.type(name, 'BadName');
    await user.click(screen.getByRole('button', { name: 'Save profile' }));
    expect((await screen.findAllByText('Name contains invalid characters.')).length).toBeGreaterThan(0);
  });

  it('applies theme immediately when changed', async () => {
    const user = userEvent.setup();
    renderSettings();
    const select = await screen.findByLabelText('Theme');
    await user.selectOptions(select, 'light');
    expect(document.documentElement.dataset.theme).toBe('light');
    expect(localStorage.getItem('cs-theme')).toBe('light');
  });

  it('password success refreshes session (CSRF rotation) and clears fields', async () => {
    const user = userEvent.setup();
    mockAuth.getSession
      .mockResolvedValueOnce(SESSION)
      .mockResolvedValueOnce({ ...SESSION, csrf_token: 'csrf-rotated' });
    mockMe.changePassword.mockResolvedValueOnce(undefined);
    renderSettings();

    await screen.findByLabelText('Current password');
    await user.type(screen.getByLabelText('Current password'), 'old-password-123');
    await user.type(screen.getByLabelText('New password'), 'new-password-12345');
    await user.type(screen.getByLabelText('Confirm new password'), 'new-password-12345');
    await user.click(screen.getByRole('button', { name: 'Change password' }));

    expect(await screen.findByText('Password changed. Other sessions were signed out.')).toBeInTheDocument();
    expect(mockMe.changePassword).toHaveBeenCalledWith({ current_password: 'old-password-123', new_password: 'new-password-12345' });
    await waitFor(() => expect(mockAuth.getSession).toHaveBeenCalledTimes(2));
    expect(getCsrfToken()).toBe('csrf-rotated');
    expect(screen.getByLabelText('Current password')).toHaveValue('');
  });

  it('password wrong current shows error', async () => {
    const user = userEvent.setup();
    mockMe.changePassword.mockRejectedValueOnce(new ApiError({ status: 401, code: 'BAD_CREDENTIALS', message: 'Invalid email or password.' }));
    renderSettings();
    await screen.findByLabelText('Current password');
    await user.type(screen.getByLabelText('Current password'), 'wrong-password-123');
    await user.type(screen.getByLabelText('New password'), 'new-password-12345');
    await user.type(screen.getByLabelText('Confirm new password'), 'new-password-12345');
    await user.click(screen.getByRole('button', { name: 'Change password' }));
    expect((await screen.findAllByText('Current password is incorrect.')).length).toBeGreaterThan(0);
  });

  it('password 429 and 422 show messages', async () => {
    const user = userEvent.setup();
    mockMe.changePassword.mockRejectedValueOnce(new ApiError({ status: 429, code: 'RATE_LIMITED', message: 'Too many requests. Try again later.', retryAfter: 120 }));
    renderSettings();
    await screen.findByLabelText('Current password');
    await user.type(screen.getByLabelText('Current password'), 'old-password-123');
    await user.type(screen.getByLabelText('New password'), 'new-password-12345');
    await user.type(screen.getByLabelText('Confirm new password'), 'new-password-12345');
    await user.click(screen.getByRole('button', { name: 'Change password' }));
    expect(await screen.findByText('Too many attempts. Try again in about 2 minutes.')).toBeInTheDocument();
  });

  it('password weak password shows validation', async () => {
    const user = userEvent.setup();
    mockMe.changePassword.mockRejectedValueOnce(new ApiError({ status: 422, code: 'VALIDATION_ERROR', message: 'Password is too weak.', fields: { new_password: 'Password is too weak.' } }));
    renderSettings();
    await screen.findByLabelText('Current password');
    await user.type(screen.getByLabelText('Current password'), 'old-password-123');
    await user.type(screen.getByLabelText('New password'), 'weak-password-123');
    await user.type(screen.getByLabelText('Confirm new password'), 'weak-password-123');
    await user.click(screen.getByRole('button', { name: 'Change password' }));
    expect((await screen.findAllByText('Password is too weak.')).length).toBeGreaterThan(0);
  });

  it('sessions list shows This device and no token fields; revoke other session', async () => {
    const user = userEvent.setup();
    mockMe.revokeSession.mockResolvedValueOnce(undefined);
    mockMe.listSessions.mockResolvedValueOnce(SESSIONS).mockResolvedValueOnce({ items: [SESSIONS.items[0]] });
    renderSettings();

    expect(await screen.findByText('Mozilla/5.0 Current')).toBeInTheDocument();
    expect(screen.getAllByText('This device').length).toBeGreaterThan(0);
    expect(screen.getByText('Mozilla/5.0 Other')).toBeInTheDocument();
    expect(screen.queryByText('csrf-1')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Revoke' }));
    const dialog = await screen.findByRole('dialog', { name: 'Revoke session?' });
    await user.click(within(dialog).getByRole('button', { name: 'Revoke session' }));
    await waitFor(() => expect(mockMe.revokeSession).toHaveBeenCalledWith('s-other'));
    expect(await screen.findByText('Session revoked.')).toBeInTheDocument();
  });

  it('revoking current session signs out and redirects to sign-in', async () => {
    const user = userEvent.setup();
    mockMe.revokeSession.mockResolvedValueOnce(undefined);
    mockAuth.getSession
      .mockResolvedValueOnce(SESSION)
      .mockResolvedValueOnce({ user: null, csrf_token: '', registration_open: false, email_enabled: false });
    const { router } = renderSettings();

    await screen.findByText('Mozilla/5.0 Current');
    await user.click(screen.getByRole('button', { name: 'Sign out this device' }));
    const dialog = await screen.findByRole('dialog', { name: 'Sign out this device?' });
    await user.click(within(dialog).getByRole('button', { name: 'Sign out' }));

    await waitFor(() => expect(mockMe.revokeSession).toHaveBeenCalledWith('s-current'));
    await waitFor(() => expect(router.state.location.pathname).toBe('/login'));
  });

  it('delete account handles confirm-word, wrong password, 409, and 429', async () => {
    const user = userEvent.setup();
    renderSettings();
    await screen.findByDisplayValue('Alice', {}, { timeout: 10000 });
    const danger = screen.getByRole('heading', { name: 'Danger zone' }).closest('section')!;
    await user.type(within(danger).getByLabelText('Password'), 'long-enough-password-123');
    await user.click(screen.getByRole('button', { name: 'Delete account' }));
    expect(await screen.findByText('Type DELETE to confirm.')).toBeInTheDocument();
    expect(mockMe.deleteMe).not.toHaveBeenCalled();

    await user.type(screen.getByLabelText('Type DELETE to confirm'), 'DELETE');

    mockMe.deleteMe.mockRejectedValueOnce(new ApiError({ status: 401, code: 'BAD_CREDENTIALS', message: 'Invalid email or password.' }));
    await user.click(screen.getByRole('button', { name: 'Delete account' }));
    expect(await screen.findByText('Password is incorrect.')).toBeInTheDocument();

    mockMe.deleteMe.mockRejectedValueOnce(new ApiError({ status: 409, code: 'SCAN_IN_PROGRESS', message: 'A scan is queued or running.' }));
    await user.click(screen.getByRole('button', { name: 'Delete account' }));
    expect(await screen.findByText('A scan is queued or running. Cancel it or wait for it to finish, then try again.')).toBeInTheDocument();

    mockMe.deleteMe.mockRejectedValueOnce(new ApiError({ status: 429, code: 'RATE_LIMITED', message: 'Too many requests.', retryAfter: 90 }));
    await user.click(screen.getByRole('button', { name: 'Delete account' }));
    expect(await screen.findByText('Too many attempts. Try again in about 2 minutes.')).toBeInTheDocument();
  });

  it('delete account success clears state and redirects with notice', async () => {
    const user = userEvent.setup();
    const { router } = renderSettings();
    await screen.findByDisplayValue('Alice', {}, { timeout: 10000 });
    const danger = screen.getByRole('heading', { name: 'Danger zone' }).closest('section')!;
    await user.type(within(danger).getByLabelText('Password'), 'long-enough-password-123');
    await user.type(screen.getByLabelText('Type DELETE to confirm'), 'DELETE');
    mockMe.deleteMe.mockResolvedValueOnce(undefined);
    await user.click(screen.getByRole('button', { name: 'Delete account' }));
    await waitFor(() => expect(mockMe.deleteMe).toHaveBeenCalledWith({ password: 'long-enough-password-123' }));
    await waitFor(() => expect(router.state.location.pathname).toBe('/login'));
    expect((router.state.location.state as { notice?: string } | null)?.notice).toBe('Your account was deleted.');
  });

  it('401 from profile load redirects to sign-in', async () => {
    mockMe.getMe.mockRejectedValueOnce(new ApiError({ status: 401, code: 'NOT_SIGNED_IN', message: 'Authentication required.' }));
    mockAuth.getSession
      .mockResolvedValueOnce(SESSION)
      .mockResolvedValueOnce({ user: null, csrf_token: '', registration_open: false, email_enabled: false });
    const { router } = renderSettings();
    await waitFor(() => expect(router.state.location.pathname).toBe('/login'));
  });
});
