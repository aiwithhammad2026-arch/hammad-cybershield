import { render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { describe, expect, it, beforeEach } from 'vitest';
import { SessionProvider } from '../lib/session';
import { routes } from '../router';

function renderRoute(path: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  return render(
    <QueryClientProvider client={qc}>
      <SessionProvider>
        <RouterProvider router={router} />
      </SessionProvider>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  window.localStorage.clear();
});

describe('routes', () => {
  it('redirects / to login when signed out', async () => {
    renderRoute('/');
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
  });

  it('renders terms page', async () => {
    renderRoute('/terms');
    expect(await screen.findByRole('heading', { name: 'Acceptable Use' })).toBeInTheDocument();
  });

  it('renders dashboard when demo session exists', async () => {
    window.localStorage.setItem('cs-demo-session', '1');
    renderRoute('/dashboard');
    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeInTheDocument();
  });

  it('renders not found for unknown route', async () => {
    renderRoute('/nope');
    expect(await screen.findByRole('heading', { name: 'Page not found' })).toBeInTheDocument();
  });
});
