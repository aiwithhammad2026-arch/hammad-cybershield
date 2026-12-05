import { cleanup, render, screen } from '@testing-library/react';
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
const mockApi = vi.hoisted(() => ({ apiRequest: vi.fn() }));

vi.mock('../api/auth', () => mockAuth);
vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  return { ...actual, apiRequest: mockApi.apiRequest };
});

import { SessionProvider } from '../lib/session';
import { routes } from '../router';

const signedIn = { user: { id: 'u1', email: 'a@example.com', name: 'Alice' }, csrf_token: 'csrf-token-1', registration_open: false, email_enabled: false };

function renderRoute(path: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  return render(
    <QueryClientProvider client={qc}>
      <SessionProvider>
        <RouterProvider router={router} />
      </SessionProvider>
    </QueryClientProvider>,
  );
}

const empty = {
  totals: { projects: 0, scans: 0, findings: 0 },
  open_critical: 0, open_high: 0, resolved: 0,
  severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
  recent_scans: [], projects: [], events: [], trend: [],
};

const full = {
  totals: { projects: 1, scans: 2, findings: 3 },
  open_critical: 1, open_high: 1, resolved: 1,
  severity: { critical: 1, high: 1, medium: 1, low: 0, info: 0 },
  recent_scans: [{ id: 'scan-1', project_id: 'p1', project_name: '<b>xss</b>', status: 'completed', created_at: '2026-12-01T00:00:00Z', finished_at: '2026-12-01T00:05:00Z', findings_count: 2 }],
  projects: [{ id: 'p1', name: '<script>alert(1)</script>', domain: 'example.com', open_findings: 3, last_scan_status: 'completed', last_scan_at: '2026-12-01T00:05:00Z' }],
  events: [{ type: 'finding_status_change', at: '2026-12-02T00:00:00Z', message: 'Finding status changed (open->false_positive)', project_id: null, finding_id: 'f1', scan_id: null }],
  trend: [{ scan_id: 'scan-1', project_id: 'p1', project_name: '<b>xss</b>', finished_at: '2026-12-01T00:05:00Z', findings_seen: 2 }],
};

beforeEach(() => { vi.clearAllMocks(); mockAuth.getSession.mockResolvedValue(signedIn); });
afterEach(() => cleanup());

describe('Dashboard 7.4b', () => {
  it('shows loading state', () => {
    mockApi.apiRequest.mockImplementation(() => new Promise(() => {}));
    renderRoute('/dashboard');
    // skeleton renders aria-hidden placeholder blocks
    expect(document.querySelector('[aria-hidden="true"]')).not.toBeNull();
  });

  it('shows real data and hostile names as plain text', async () => {
    mockApi.apiRequest.mockImplementation(async (path: string) => {
      if (path === '/api/v1/dashboard/summary') return full;
      throw new Error(`unexpected ${path}`);
    });
    renderRoute('/dashboard');
    expect(await screen.findByText('Open findings')).toBeInTheDocument();
    expect(screen.getAllByText('3').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('Resolved')).toBeInTheDocument();
    expect(screen.getAllByText('<script>alert(1)</script>').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('<b>xss</b>').length).toBeGreaterThanOrEqual(1);
    // recent scan title is "<project name> · <date>" and short id is secondary text
    expect(screen.getByRole('link', { name: /<b>xss<\/b> · 2026-12-01 00:00:00/ })).toHaveAttribute('href', '/scans/scan-1');
    expect(screen.getByRole('link', { name: '<script>alert(1)</script>' })).toHaveAttribute('href', '/projects/p1');
    // event label/message readable
    expect(screen.getByText('Status changed: Open → False positive')).toBeInTheDocument();
    expect(screen.getAllByText(/^Status changed$/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByRole('link', { name: 'Open finding' })).toHaveAttribute('href', '/vulnerabilities/f1');
  });

  it('caps trend bar width for a single scan', async () => {
    mockApi.apiRequest.mockImplementation(async (path: string) => {
      if (path === '/api/v1/dashboard/summary') return { ...full, trend: [full.trend[0]] };
      throw new Error(`unexpected ${path}`);
    });
    const { container } = renderRoute('/dashboard');
    await screen.findByText('Open findings');
    const rect = container.querySelector('svg rect');
    expect(rect).not.toBeNull();
    expect(Number(rect?.getAttribute('width'))).toBeLessThanOrEqual(48);
  });

  it('shows error state', async () => {
    mockApi.apiRequest.mockImplementation(async () => { throw new Error('boom'); });
    renderRoute('/dashboard');
    expect(await screen.findByText('Could not load dashboard.')).toBeInTheDocument();
  });

  it('shows empty account state', async () => {
    mockApi.apiRequest.mockImplementation(async (path: string) => {
      if (path === '/api/v1/dashboard/summary') return empty;
      throw new Error(`unexpected ${path}`);
    });
    renderRoute('/dashboard');
    expect(await screen.findByText('No data yet')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Go to projects' })).toHaveAttribute('href', '/projects');
  });
});
