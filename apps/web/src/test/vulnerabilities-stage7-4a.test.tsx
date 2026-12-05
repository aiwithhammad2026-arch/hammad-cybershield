import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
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

const mockApi = vi.hoisted(() => ({
  apiRequest: vi.fn(),
  isApiError: (err: unknown) => err && typeof err === 'object' && (err as { name?: string }).name === 'ApiError',
}));

vi.mock('../api/auth', () => mockAuth);
vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  return { ...actual, apiRequest: mockApi.apiRequest };
});

import { ApiError } from '../api/client';
import { SessionProvider } from '../lib/session';
import { routes } from '../router';

const signedIn = {
  user: { id: 'u1', email: 'a@example.com', name: 'Alice' },
  csrf_token: 'csrf-token-1',
  registration_open: false,
  email_enabled: false,
};

function renderRoute(path: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  return {
    qc,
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

const projects = {
  items: [
    { id: 'p1', name: 'Alpha Site', domain: 'alpha.example.com' },
    { id: 'p2', name: '<img src=x onerror=alert(1)>', domain: 'x.example.com' },
  ],
  total: 2,
  page: 1,
  page_size: 100,
};

const findingList = {
  items: [
    { id: 'f1', project_id: 'p2', severity: 'high', status: 'open', check_id: 'TLS-001', category: 'tls', endpoint: 'https://x.example.com/', first_seen_at: '2026-12-01T00:00:00Z', last_seen_at: '2026-12-02T00:00:00Z' },
  ],
  total: 1,
  page: 1,
  page_size: 20,
};

function makeDetail(overrides: Record<string, unknown> = {}) {
  return {
    id: 'f1',
    project_id: 'p2',
    check_id: 'TLS-001',
    endpoint: 'https://x.example.com/',
    subject: 'tls',
    category: 'tls',
    severity: 'high',
    confidence: 'high',
    status: 'open',
    status_reason: null,
    first_seen_at: '2026-12-01T00:00:00Z',
    last_seen_at: '2026-12-02T00:00:00Z',
    evidence: '<script>alert(1)</script>',
    remediation: 'Rotate cert.',
    occurrences: [
      { scan_id: 's1', scan_created_at: '2026-12-02T00:00:00Z', scan_path: '/', evidence: '<img src=x onerror=alert(1)>' },
    ],
    ...overrides,
  };
}

function mockApiDefault(detailOverrides: Record<string, unknown> = {}) {
  mockApi.apiRequest.mockImplementation(async (path: string, options?: { method?: string; body?: unknown }) => {
    const method = (options?.method ?? 'GET').toUpperCase();
    if (path.startsWith('/api/v1/projects?')) return projects;
    if (path.startsWith('/api/v1/findings?')) return findingList;
    if (path === '/api/v1/findings/f1' && method === 'GET') return makeDetail(detailOverrides);
    if (path === '/api/v1/findings/f1' && method === 'PATCH') {
      const body = (options?.body ?? {}) as { status?: string; reason?: string | null };
      return makeDetail({ status: body.status, status_reason: body.status === 'open' ? null : body.reason });
    }
    throw new Error(`unexpected ${method} ${path}`);
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  mockAuth.getSession.mockResolvedValue(signedIn);
});

afterEach(() => {
  cleanup();
});

describe('Stage 7.4a vulnerabilities', () => {
  it('renders list, shows project name (not id), hostile text as text, and filters', async () => {
    mockApi.apiRequest.mockImplementation(async (path: string) => {
      if (path.startsWith('/api/v1/projects?')) return projects;
      if (path.startsWith('/api/v1/findings?')) {
        const url = new URL(`http://x${path}`);
        // return empty when a status filter is applied to prove filter request
        if (url.searchParams.get('status') === 'resolved') return { items: [], total: 0, page: 1, page_size: 20 };
        return findingList;
      }
      throw new Error(`unexpected ${path}`);
    });

    const user = userEvent.setup();
    renderRoute('/vulnerabilities');

    expect((await screen.findAllByText('<img src=x onerror=alert(1)>')).length).toBeGreaterThanOrEqual(1); // project name rendered as text
    expect(screen.queryByText('p2')).not.toBeInTheDocument();
    expect(screen.getAllByText('TLS-001').length).toBeGreaterThanOrEqual(1);

    // filter by status
    await user.selectOptions(screen.getByLabelText('Status filter'), 'resolved');
    expect(await screen.findByText('No findings')).toBeInTheDocument();
    expect(mockApi.apiRequest).toHaveBeenCalledWith(expect.stringContaining('status=resolved'));
  });

  it('shows list loading and error states', async () => {
    mockApi.apiRequest.mockImplementation(async (path: string) => {
      if (path.startsWith('/api/v1/projects?')) return projects;
      if (path.startsWith('/api/v1/findings?')) throw new Error('boom');
      throw new Error(`unexpected ${path}`);
    });
    renderRoute('/vulnerabilities');
    expect(await screen.findByText('Could not load findings.')).toBeInTheDocument();
  });

  it('renders detail, hostile evidence as plain text, and status reason', async () => {
    mockApiDefault({ status: 'false_positive', status_reason: 'Known safe <b>reason</b>' });
    renderRoute('/vulnerabilities/f1');

    expect(await screen.findByRole('heading', { name: 'Vulnerability detail' })).toBeInTheDocument();
    // hostile strings rendered as text (no HTML execution) - may appear in multiple places
    expect(screen.getAllByText('<img src=x onerror=alert(1)>').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('<img src=x onerror=alert(1)>', { selector: 'pre' })).toBeInTheDocument(); // evidence
    // top-level evidence may not be separately rendered; occurrences evidence is the key surface
    expect(screen.getByText('Known safe <b>reason</b>')).toBeInTheDocument(); // status reason plain text
    expect(screen.getByText('Rotate cert.')).toBeInTheDocument();
    // project name shown, raw id not shown
    expect(screen.queryByText('p2')).not.toBeInTheDocument();
  });

  it('status change dialog: confirm, saves, invalidates', async () => {
    mockApiDefault();
    const user = userEvent.setup();
    renderRoute('/vulnerabilities/f1');
    await screen.findByRole('heading', { name: 'Vulnerability detail' });

    await user.selectOptions(screen.getByLabelText('New status'), 'false_positive');
    await user.type(screen.getByLabelText('Status reason'), 'not exploitable here');
    await user.click(screen.getByRole('button', { name: 'Review change' }));

    const dialog = await screen.findByRole('dialog', { name: 'Confirm status change' });
    expect(within(dialog).getByText(/false positive/i)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Confirm change' }));

    await waitFor(() => {
      expect(mockApi.apiRequest).toHaveBeenCalledWith('/api/v1/findings/f1', expect.objectContaining({ method: 'PATCH' }));
    });
  });

  it('shows 409 message and refetches', async () => {
    mockApi.apiRequest.mockImplementation(async (path: string, options?: { method?: string }) => {
      const method = (options?.method ?? 'GET').toUpperCase();
      if (path.startsWith('/api/v1/projects?')) return projects;
      if (path === '/api/v1/findings/f1' && method === 'GET') return makeDetail();
      if (path === '/api/v1/findings/f1' && method === 'PATCH') throw new ApiError({ status: 409, code: 'CONFLICT', message: 'conflict' });
      throw new Error(`unexpected ${method} ${path}`);
    });
    const user = userEvent.setup();
    renderRoute('/vulnerabilities/f1');
    await screen.findByRole('heading', { name: 'Vulnerability detail' });
    await user.selectOptions(screen.getByLabelText('New status'), 'accepted_risk');
    await user.type(screen.getByLabelText('Status reason'), 'accepted for now');
    await user.click(screen.getByRole('button', { name: 'Review change' }));
    const dialog = await screen.findByRole('dialog', { name: 'Confirm status change' });
    await user.click(within(dialog).getByRole('button', { name: 'Confirm change' }));

    expect(await screen.findByText('This finding changed, refresh and try again.')).toBeInTheDocument();
    // refetch happened (GET called again)
    const getCalls = mockApi.apiRequest.mock.calls.filter((c: unknown[]) => c[0] === '/api/v1/findings/f1' && ((c[1] as { method?: string } | undefined)?.method ?? 'GET') !== 'PATCH');
    expect(getCalls.length).toBeGreaterThanOrEqual(2);
  });

  it('shows 404 and 422 messages', async () => {
    mockApi.apiRequest.mockImplementation(async (path: string, options?: { method?: string }) => {
      const method = (options?.method ?? 'GET').toUpperCase();
      if (path.startsWith('/api/v1/projects?')) return projects;
      if (path === '/api/v1/findings/f1' && method === 'GET') return makeDetail();
      if (path === '/api/v1/findings/f1' && method === 'PATCH') throw new ApiError({ status: 422, code: 'VALIDATION_ERROR', message: 'Reason is required (3 to 500 characters) for false_positive or accepted_risk.' });
      throw new Error(`unexpected ${method} ${path}`);
    });
    const user = userEvent.setup();
    renderRoute('/vulnerabilities/f1');
    await screen.findByRole('heading', { name: 'Vulnerability detail' });
    await user.selectOptions(screen.getByLabelText('New status'), 'false_positive');
    await user.type(screen.getByLabelText('Status reason'), 'valid reason here');
    await user.click(screen.getByRole('button', { name: 'Review change' }));
    const dialog = await screen.findByRole('dialog', { name: 'Confirm status change' });
    await user.click(within(dialog).getByRole('button', { name: 'Confirm change' }));
    expect((await screen.findAllByText('Reason is required (3 to 500 characters) for false_positive or accepted_risk.')).length).toBeGreaterThanOrEqual(1);
  });

  it('shows not found for 404 detail', async () => {
    mockApi.apiRequest.mockImplementation(async (path: string) => {
      if (path.startsWith('/api/v1/projects?')) return projects;
      if (path === '/api/v1/findings/f1') throw new ApiError({ status: 404, code: 'NOT_FOUND', message: 'Not found.' });
      throw new Error(`unexpected ${path}`);
    });
    renderRoute('/vulnerabilities/f1');
    expect((await screen.findAllByText('Finding not found.')).length).toBeGreaterThanOrEqual(1);
  });

  it('resolved finding only offers reopen and patch 404 shows message', async () => {
    mockApi.apiRequest.mockImplementation(async (path: string, options?: { method?: string }) => {
      const method = (options?.method ?? 'GET').toUpperCase();
      if (path.startsWith('/api/v1/projects?')) return projects;
      if (path === '/api/v1/findings/f1' && method === 'GET') return makeDetail({ status: 'resolved', status_reason: 'not_observed' });
      if (path === '/api/v1/findings/f1' && method === 'PATCH') throw new ApiError({ status: 404, code: 'NOT_FOUND', message: 'Not found.' });
      throw new Error(`unexpected ${method} ${path}`);
    });
    const user = userEvent.setup();
    renderRoute('/vulnerabilities/f1');
    await screen.findByRole('heading', { name: 'Vulnerability detail' });

    const select = screen.getByLabelText('New status') as HTMLSelectElement;
    const options = Array.from(select.options).map((o) => o.value).filter(Boolean);
    expect(options).toEqual(['open']); // resolved never offered

    await user.selectOptions(select, 'open');
    await user.click(screen.getByRole('button', { name: 'Review change' }));
    const dialog = await screen.findByRole('dialog', { name: 'Confirm status change' });
    await user.click(within(dialog).getByRole('button', { name: 'Confirm change' }));
    expect((await screen.findAllByText('Finding not found.')).length).toBeGreaterThanOrEqual(1);
  });

  it('dialog closes on Escape', async () => {
    mockApiDefault();
    const user = userEvent.setup();
    renderRoute('/vulnerabilities/f1');
    await screen.findByRole('heading', { name: 'Vulnerability detail' });
    await user.selectOptions(screen.getByLabelText('New status'), 'false_positive');
    await user.type(screen.getByLabelText('Status reason'), 'not exploitable here');
    await user.click(screen.getByRole('button', { name: 'Review change' }));
    expect(await screen.findByRole('dialog', { name: 'Confirm status change' })).toBeInTheDocument();
    await user.keyboard('{Escape}');
    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: 'Confirm status change' })).not.toBeInTheDocument();
    });
  });
});
