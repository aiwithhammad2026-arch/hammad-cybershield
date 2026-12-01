import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../api/env', () => ({ IS_MOCK: false, API_MODE: 'real' }));

const mockAuth = vi.hoisted(() => ({
  getSession: vi.fn(),
  login: vi.fn(),
  register: vi.fn(),
  forgotPassword: vi.fn(),
  resetPassword: vi.fn(),
  logout: vi.fn(),
  demoEnter: vi.fn(),
}));

vi.mock('../api/auth', () => mockAuth);

import { routes } from '../router';
import { SessionProvider } from '../lib/session';
import { setCsrfToken } from '../api/client';
import { sanitizeReturnTo } from '../lib/return-to';
import { Input } from '../components/ui/input';

function renderRoute(path: string, initialEntries?: Array<string | { pathname: string; state?: unknown }>) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  const router = createMemoryRouter(routes, { initialEntries: initialEntries ?? [path] });
  return {
    router,
    ...render(
      <QueryClientProvider client={qc}>
        <SessionProvider>
          <RouterProvider router={router} />
        </SessionProvider>
      </QueryClientProvider>,
    ),
  };
}

function signedOutSession(overrides: Record<string, unknown> = {}) {
  return {
    user: null,
    csrf_token: '',
    registration_open: false,
    email_enabled: false,
    ...overrides,
  };
}

function signedInSession(overrides: Record<string, unknown> = {}) {
  return {
    user: { id: 'u1', email: 'a@example.com', name: 'Alice' },
    csrf_token: 'csrf-token-1',
    registration_open: false,
    email_enabled: false,
    ...overrides,
  };
}

beforeEach(() => {
  window.localStorage.clear();
  setCsrfToken('');
  mockAuth.getSession.mockReset();
  mockAuth.login.mockReset();
  mockAuth.register.mockReset();
  mockAuth.forgotPassword.mockReset();
  mockAuth.resetPassword.mockReset();
  mockAuth.logout.mockReset();
  mockAuth.demoEnter.mockReset();
  mockAuth.getSession.mockResolvedValue(signedOutSession());
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('Stage 2 auth pages', () => {
  it('route guard redirects signed-out user to login and returns after login', async () => {
    const user = userEvent.setup();
    mockAuth.getSession
      .mockResolvedValueOnce(signedOutSession())
      .mockResolvedValueOnce(signedOutSession())
      .mockResolvedValueOnce(signedInSession());
    mockAuth.login.mockResolvedValue({ user: signedInSession().user });

    const { router } = renderRoute('/dashboard');
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
    expect(router.state.location.pathname).toBe('/login');

    await user.type(screen.getByLabelText('Email'), 'a@example.com');
    await user.type(screen.getByLabelText('Password'), 'long-enough-password-1');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/dashboard');
    });
    expect(mockAuth.login).toHaveBeenCalledWith({ email: 'a@example.com', password: 'long-enough-password-1' });
  });

  it('does not allow open redirect return target', async () => {
    const user = userEvent.setup();
    let signedIn = false;
    mockAuth.getSession.mockImplementation(async () =>
      signedIn ? signedInSession() : signedOutSession(),
    );
    mockAuth.login.mockImplementation(async () => {
      signedIn = true;
      return { user: signedInSession().user };
    });

    const { router } = renderRoute('/login', [
      { pathname: '/login', state: { from: 'https://evil.example/phish' } },
    ]);

    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
    await user.type(screen.getByLabelText('Email'), 'a@example.com');
    await user.type(screen.getByLabelText('Password'), 'long-enough-password-1');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    await waitFor(
      () => {
        expect(router.state.location.pathname).toBe('/dashboard');
      },
      { timeout: 5000 },
    );
    expect(mockAuth.login).toHaveBeenCalledWith({
      email: 'a@example.com',
      password: 'long-enough-password-1',
    });
  });

  it('login shows one neutral error for bad credentials', async () => {
    const user = userEvent.setup();
    const { ApiError } = await import('../api/client');
    mockAuth.login.mockRejectedValue(new ApiError({ status: 401, code: 'BAD_CREDENTIALS', message: 'Invalid email or password.' }));

    renderRoute('/login');
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
    await user.type(screen.getByLabelText('Email'), 'a@example.com');
    await user.type(screen.getByLabelText('Password'), 'wrong-password');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid email or password.');
  });

  it('login shows wait time on 429', async () => {
    const user = userEvent.setup();
    const { ApiError } = await import('../api/client');
    mockAuth.login.mockRejectedValue(
      new ApiError({ status: 429, code: 'RATE_LIMITED', message: 'Too many requests. Try again later.', retryAfter: 30 }),
    );

    renderRoute('/login');
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
    await user.type(screen.getByLabelText('Email'), 'a@example.com');
    await user.type(screen.getByLabelText('Password'), 'wrong-password');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('Try again in 30 seconds');
  });

  it('register shows closed-registration state', async () => {
    mockAuth.getSession.mockResolvedValue(signedOutSession({ registration_open: false }));
    renderRoute('/register');
    expect(await screen.findByRole('heading', { name: 'Create account' })).toBeInTheDocument();
    expect(screen.getByText(/Registration is currently closed/i)).toBeInTheDocument();
  });

  it('register validates password rules and terms', async () => {
    const user = userEvent.setup();
    mockAuth.getSession.mockResolvedValue(signedOutSession({ registration_open: true }));

    renderRoute('/register');
    expect(await screen.findByRole('heading', { name: 'Create account' })).toBeInTheDocument();
    await user.type(screen.getByLabelText('Name'), 'Alice');
    await user.type(screen.getByLabelText('Email'), 'a@example.com');
    await user.type(screen.getByLabelText('Password'), 'short');
    await user.click(screen.getByRole('button', { name: 'Create account' }));

    expect(await screen.findByText('Password must be at least 12 characters.')).toBeInTheDocument();
    expect(screen.getByText('You must accept the terms to create an account.')).toBeInTheDocument();
    expect(mockAuth.register).not.toHaveBeenCalled();
  });

  it('forgot password does not call API when email is disabled and shows real reset-link command', async () => {
    const user = userEvent.setup();
    mockAuth.getSession.mockResolvedValue(signedOutSession({ email_enabled: false }));

    renderRoute('/forgot-password');
    expect(await screen.findByRole('heading', { name: 'Forgot password' })).toBeInTheDocument();
    expect(screen.getByText(/Email delivery is not configured/i)).toBeInTheDocument();

    await user.type(screen.getByLabelText('Email'), 'a@example.com');
    expect(screen.getByText(/uv run python -m app\.cli reset-link --email a@example\.com/)).toBeInTheDocument();
    expect(mockAuth.forgotPassword).not.toHaveBeenCalled();
  });

  it('reset password reads token and removes it from address bar immediately', async () => {
    mockAuth.getSession.mockResolvedValue(signedOutSession());
    const { router } = renderRoute('/reset-password?token=secret-token');

    expect(await screen.findByRole('heading', { name: 'Reset password' })).toBeInTheDocument();
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/reset-password');
      expect(router.state.location.search).toBe('');
    });
    expect(screen.getByLabelText('New password')).toBeInTheDocument();
    expect(screen.queryByText(/secret-token/)).not.toBeInTheDocument();
  });

  it('reset password handles invalid or expired link', async () => {
    const user = userEvent.setup();
    const { ApiError } = await import('../api/client');
    mockAuth.getSession.mockResolvedValue(signedOutSession());
    mockAuth.resetPassword.mockRejectedValue(new ApiError({ status: 400, code: 'TOKEN_INVALID', message: 'Reset token is invalid or expired.' }));

    renderRoute('/reset-password?token=bad-token');
    expect(await screen.findByLabelText('New password')).toBeInTheDocument();
    await user.type(screen.getByLabelText('New password'), 'new-long-enough-password-1');
    await user.type(screen.getByLabelText('Confirm new password'), 'new-long-enough-password-1');
    await user.click(screen.getByRole('button', { name: 'Reset password' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('This reset link is invalid or has expired');
  });

  it('sign out button works', async () => {
    const user = userEvent.setup();
    mockAuth.getSession
      .mockResolvedValueOnce(signedInSession())
      .mockResolvedValueOnce(signedOutSession());
    mockAuth.logout.mockResolvedValue(undefined);

    const { router } = renderRoute('/dashboard');
    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Sign out' }));

    await waitFor(() => {
      expect(mockAuth.logout).toHaveBeenCalled();
    });
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/login');
    });
  });
  it('does not store passwords, tokens, or CSRF in localStorage or console logs', async () => {
    const user = userEvent.setup();
    const setItemSpy = vi.spyOn(Storage.prototype, 'setItem');
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const infoSpy = vi.spyOn(console, 'info').mockImplementation(() => {});
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    mockAuth.getSession
      .mockResolvedValueOnce(signedOutSession())
      .mockResolvedValueOnce(signedOutSession())
      .mockResolvedValueOnce(signedInSession({ csrf_token: 'super-secret-csrf' }));
    mockAuth.login.mockResolvedValue({ user: signedInSession().user });

    renderRoute('/login');
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
    await user.type(screen.getByLabelText('Email'), 'a@example.com');
    await user.type(screen.getByLabelText('Password'), 'long-enough-password-1');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    await waitFor(() => expect(mockAuth.login).toHaveBeenCalled());

    const sensitive = ['long-enough-password-1', 'super-secret-csrf', 'secret-token'];
    for (const call of setItemSpy.mock.calls) {
      const joined = call.map(String).join(' ');
      for (const s of sensitive) expect(joined).not.toContain(s);
    }
    const consoleCalls = [...logSpy.mock.calls, ...infoSpy.mock.calls, ...warnSpy.mock.calls, ...errorSpy.mock.calls];
    for (const call of consoleCalls) {
      const joined = call.map(String).join(' ');
      for (const s of sensitive) expect(joined).not.toContain(s);
    }
  });

  it('refetches session after register and password reset', async () => {
    const user = userEvent.setup();
    mockAuth.getSession.mockResolvedValue(signedOutSession({ registration_open: true }));
    mockAuth.register.mockImplementation(async () => {
      mockAuth.getSession.mockResolvedValue(signedInSession());
      return { user: signedInSession().user };
    });

    const { router } = renderRoute('/register');
    expect(await screen.findByRole('heading', { name: 'Create account' })).toBeInTheDocument();
    const initialCalls = mockAuth.getSession.mock.calls.length;
    await user.type(screen.getByLabelText('Name'), 'Alice');
    await user.type(screen.getByLabelText('Email'), 'a@example.com');
    await user.type(screen.getByLabelText('Password'), 'long-enough-password-1');
    await user.click(screen.getByRole('checkbox', { name: /I accept the/i }));
    await user.click(screen.getByRole('button', { name: 'Create account' }));

    await waitFor(() => expect(mockAuth.register).toHaveBeenCalled());
    await waitFor(() => expect(mockAuth.getSession.mock.calls.length).toBeGreaterThan(initialCalls));
    await waitFor(() => expect(router.state.location.pathname).toBe('/dashboard'));

    cleanup();

    mockAuth.getSession.mockReset();
    mockAuth.resetPassword.mockReset();
    mockAuth.getSession.mockResolvedValue(signedOutSession());
    mockAuth.resetPassword.mockResolvedValue(undefined);

    renderRoute('/reset-password?token=tok123');
    expect(await screen.findByLabelText('New password')).toBeInTheDocument();
    const callsBeforeReset = mockAuth.getSession.mock.calls.length;
    await user.type(screen.getByLabelText('New password'), 'new-long-enough-password-1');
    await user.type(screen.getByLabelText('Confirm new password'), 'new-long-enough-password-1');
    await user.click(screen.getByRole('button', { name: 'Reset password' }));
    await waitFor(() =>
      expect(mockAuth.resetPassword).toHaveBeenCalledWith({ token: 'tok123', password: 'new-long-enough-password-1' }),
    );
    await waitFor(() => expect(mockAuth.getSession.mock.calls.length).toBeGreaterThan(callsBeforeReset));
  });

  it('login shows clear message for 5xx/network and only neutral for 401 BAD_CREDENTIALS', async () => {
    const user = userEvent.setup();
    const { ApiError } = await import('../api/client');
    mockAuth.getSession.mockResolvedValue(signedOutSession());

    renderRoute('/login');
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();

    mockAuth.login.mockRejectedValueOnce(new ApiError({ status: 500, code: 'INTERNAL_ERROR', message: 'Internal server error.' }));
    await user.type(screen.getByLabelText('Email'), 'a@example.com');
    await user.type(screen.getByLabelText('Password'), 'long-enough-password-1');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Unable to sign in. Please try again later.');
    expect(screen.queryByText('Invalid email or password.')).not.toBeInTheDocument();

    mockAuth.login.mockRejectedValueOnce(new Error('network down'));
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Unable to reach the server. Check your connection and try again.');
  });

  it('shows session error with Retry on auth pages when session fetch fails', async () => {
    mockAuth.getSession.mockRejectedValue(new Error('network down'));

    renderRoute('/register');
    expect(await screen.findByRole('heading', { name: 'Create account' })).toBeInTheDocument();
    expect(await screen.findByRole('alert')).toHaveTextContent(/Unable to load session/i);
    expect(screen.getByRole('button', { name: /Retry/i })).toBeInTheDocument();
    expect(screen.queryByText(/Registration is currently closed/i)).not.toBeInTheDocument();

    cleanup();
    mockAuth.getSession.mockReset();
    mockAuth.getSession.mockRejectedValue(new Error('network down'));
    renderRoute('/forgot-password');
    expect(await screen.findByRole('heading', { name: 'Forgot password' })).toBeInTheDocument();
    expect(await screen.findByRole('alert')).toHaveTextContent(/Unable to load session/i);
    expect(screen.queryByText(/uv run python -m app\.cli reset-link/)).not.toBeInTheDocument();
  });

  it('allows reset-password while signed in and signs out after success', async () => {
    const user = userEvent.setup();
    mockAuth.getSession
      .mockResolvedValueOnce(signedInSession())
      .mockResolvedValueOnce(signedInSession())
      .mockResolvedValueOnce(signedOutSession());
    mockAuth.resetPassword.mockResolvedValue(undefined);

    renderRoute('/reset-password?token=tok123');
    expect(await screen.findByLabelText('New password')).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Overview' })).not.toBeInTheDocument();

    await user.type(screen.getByLabelText('New password'), 'new-long-enough-password-1');
    await user.type(screen.getByLabelText('Confirm new password'), 'new-long-enough-password-1');
    await user.click(screen.getByRole('button', { name: 'Reset password' }));
    await waitFor(() => expect(mockAuth.resetPassword).toHaveBeenCalled());
    expect(await screen.findByText(/Your password has been reset/)).toBeInTheDocument();
  });

  it('register shows field errors from API error.fields', async () => {
    const user = userEvent.setup();
    const { ApiError } = await import('../api/client');
    mockAuth.getSession.mockResolvedValue(signedOutSession({ registration_open: true }));
    mockAuth.register.mockRejectedValue(new ApiError({ status: 422, code: 'VALIDATION_ERROR', message: 'Invalid input', fields: { email: 'Email is invalid', password: 'Password is too common.' } }));

    renderRoute('/register');
    expect(await screen.findByRole('heading', { name: 'Create account' })).toBeInTheDocument();
    await user.type(screen.getByLabelText('Name'), 'Alice');
    await user.type(screen.getByLabelText('Email'), 'bad');
    await user.type(screen.getByLabelText('Password'), 'long-enough-password-1');
    await user.click(screen.getByRole('checkbox', { name: /I accept the/i }));
    await user.click(screen.getByRole('button', { name: 'Create account' }));

    expect(await screen.findByText('Email is invalid')).toBeInTheDocument();
    expect(screen.getByText('Password is too common.')).toBeInTheDocument();
  });

  it('reset form shows password field error from API fields', async () => {
    const user = userEvent.setup();
    const { ApiError } = await import('../api/client');
    mockAuth.getSession.mockResolvedValue(signedOutSession());
    mockAuth.resetPassword.mockRejectedValue(new ApiError({ status: 422, code: 'VALIDATION_ERROR', message: 'Validation failed.', fields: { password: 'Password is too common.' } }));

    renderRoute('/reset-password?token=tok123');
    expect(await screen.findByLabelText('New password')).toBeInTheDocument();
    await user.type(screen.getByLabelText('New password'), 'long-enough-password-1');
    await user.type(screen.getByLabelText('Confirm new password'), 'long-enough-password-1');
    await user.click(screen.getByRole('button', { name: 'Reset password' }));

    expect(await screen.findByText('Password is too common.')).toBeInTheDocument();
  });

  it('keeps field error text outside label so accessible name stays stable', () => {
    const { rerender } = render(<Input label="Password" name="password" />);
    expect(screen.getByLabelText('Password')).toHaveAccessibleName('Password');
    rerender(<Input label="Password" name="password" error="Password is too common." />);
    expect(screen.getByLabelText('Password')).toHaveAccessibleName('Password');
  });

  it('sanitizeReturnTo rejects normalized paths starting with //', () => {
    expect(sanitizeReturnTo('/..//evil.example')).toBeNull();
    expect(sanitizeReturnTo('/%2e%2e//evil.example')).toBeNull();
    expect(sanitizeReturnTo('/dashboard')).toBe('/dashboard');
  });
});
