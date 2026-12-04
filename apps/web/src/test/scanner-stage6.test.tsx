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

const mockProjects = vi.hoisted(() => ({
  listProjects: vi.fn(),
  createProject: vi.fn(),
  getProject: vi.fn(),
  updateProject: vi.fn(),
  deleteProject: vi.fn(),
  verifyProject: vi.fn(),
}));

const mockScans = vi.hoisted(() => ({
  listScans: vi.fn(),
  getScan: vi.fn(),
  createScan: vi.fn(),
  cancelScan: vi.fn(),
}));

vi.mock('../api/auth', () => mockAuth);
vi.mock('../api/projects', () => mockProjects);
vi.mock('../api/scans', () => mockScans);

import { ApiError } from '../api/client';
import { SessionProvider } from '../lib/session';
import { routes } from '../router';

function renderRoute(path: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  const router = createMemoryRouter(routes, { initialEntries: [path] });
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

const signedIn = {
  user: { id: 'u1', email: 'a@example.com', name: 'Alice' },
  csrf_token: 'csrf-token-1',
  registration_open: false,
  email_enabled: false,
};

const verifiedProject = {
  id: 'p1',
  name: 'Verified Site',
  domain: 'example.com',
  verification_token: 'tok123',
  verified_at: '2026-12-01T00:00:00Z',
  created_at: '2026-12-01T00:00:00Z',
  last_scan_at: null,
  risk: null,
};

const unverifiedProject = {
  id: 'p2',
  name: 'Unverified Site',
  domain: 'unverified.com',
  verification_token: 'tok456',
  verified_at: null,
  created_at: '2026-12-01T00:00:00Z',
  last_scan_at: null,
  risk: null,
};

const scanResponse = {
  id: 's1',
  project_id: 'p1',
  path: '/',
  status: 'queued',
  progress: 0,
  cancel_requested: false,
  authorized_at: '2026-12-01T00:00:00Z',
  error_code: null,
  created_at: '2026-12-01T00:00:00Z',
  started_at: null,
  finished_at: null,
  heartbeat_at: null,
};

const scanDetailCompleted = {
  ...scanResponse,
  status: 'completed',
  progress: 100,
  started_at: '2026-12-01T00:00:01Z',
  finished_at: '2026-12-01T00:00:02Z',
  checks: [
    { check_id: 'TLS-001', outcome: 'passed' },
    { check_id: 'TLS-002', outcome: 'passed' },
    { check_id: 'TLS-003', outcome: 'passed' },
    { check_id: 'HDR-001', outcome: 'failed' },
    { check_id: 'HDR-002', outcome: 'passed' },
    { check_id: 'HDR-003', outcome: 'passed' },
    { check_id: 'HDR-004', outcome: 'passed' },
    { check_id: 'HDR-005', outcome: 'passed' },
    { check_id: 'CKE-001', outcome: 'passed' },
    { check_id: 'CKE-002', outcome: 'passed' },
    { check_id: 'CKE-003', outcome: 'passed' },
    { check_id: 'INF-001', outcome: 'passed' },
    { check_id: 'INF-002', outcome: 'failed' },
  ],
  findings: [
    {
      id: 'f1',
      project_id: 'p1',
      check_id: 'HDR-001',
      endpoint: 'https://example.com/',
      subject: 'strict-transport-security',
      category: 'headers',
      severity: 'medium',
      confidence: 'high',
      status: 'open',
      first_seen_at: '2026-12-01T00:00:02Z',
      last_seen_at: '2026-12-01T00:00:02Z',
      evidence: 'Missing Strict-Transport-Security header',
      remediation: 'Add a Strict-Transport-Security header with a strong max-age (e.g. max-age=31536000; includeSubDomains) after confirming HTTPS works everywhere.',
    },
  ],
};

const projectDetail = {
  project: {
    id: 'p1',
    name: 'Verified Site',
    domain: 'example.com',
    verification_token: 'tok123',
    verified_at: '2026-12-01T00:00:00Z',
    created_at: '2026-12-01T00:00:00Z',
  },
  trend: [],
};

beforeEach(() => {
  window.localStorage.clear();
  mockAuth.getSession.mockReset();
  mockAuth.getSession.mockResolvedValue(signedIn);
  Object.values(mockProjects).forEach((fn) => (fn as ReturnType<typeof vi.fn>).mockReset());
  Object.values(mockScans).forEach((fn) => (fn as ReturnType<typeof vi.fn>).mockReset());
  mockProjects.getProject.mockResolvedValue(projectDetail);
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('Scanner Stage 6.4', () => {
  it('shows verified project picker, unverified verify link, and disables Start until project selected and authorized', async () => {
    const user = userEvent.setup();
    mockProjects.listProjects.mockResolvedValue({ items: [verifiedProject, unverifiedProject], total: 2, page: 1, page_size: 100 });
    renderRoute('/scanner');

    expect(await screen.findByRole('heading', { name: 'Website Scanner' })).toBeInTheDocument();
    expect(await screen.findByRole('option', { name: /Verified Site \(example.com\)/ })).toBeInTheDocument();
    expect(screen.getByText(/Unverified Site \(unverified.com\)/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Verify' })).toHaveAttribute('href', '/projects/p2');

    const start = screen.getByRole('button', { name: 'Start scan' });
    expect(start).toBeDisabled(); // project auto-selected but auth not checked
    await user.click(screen.getByRole('checkbox'));
    expect(screen.getByRole('button', { name: 'Start scan' })).toBeEnabled();
    await user.selectOptions(screen.getByLabelText('Verified project'), '');
    expect(screen.getByRole('button', { name: 'Start scan' })).toBeDisabled();
    expect(mockScans.createScan).not.toHaveBeenCalled();
  });

  it('starts scan, prevents double submit, polls, and cancels', async () => {
    const user = userEvent.setup();
    mockProjects.listProjects.mockResolvedValue({ items: [verifiedProject], total: 1, page: 1, page_size: 100 });
    let resolveCreate: (v: unknown) => void = () => {};
    mockScans.createScan.mockImplementation(() => new Promise((r) => { resolveCreate = r; }));
    mockScans.getScan.mockResolvedValue({ ...scanResponse, status: 'queued' });
    mockScans.cancelScan.mockResolvedValue({ ...scanResponse, status: 'cancelled', cancel_requested: true });

    renderRoute('/scanner');
    await screen.findByRole('option', { name: /Verified Site/ });
    await user.click(screen.getByRole('checkbox'));
    await user.click(screen.getByRole('button', { name: 'Start scan' }));
    expect(screen.getByRole('button', { name: 'Starting...' })).toBeDisabled();

    resolveCreate(scanResponse);
    expect(await screen.findByText('Queued (waiting for worker).')).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: 'Cancel scan' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Cancel scan' }));
    await waitFor(() => expect(mockScans.cancelScan).toHaveBeenCalledWith('s1'));
  });

  it('shows queued >30s worker message', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    mockProjects.listProjects.mockResolvedValue({ items: [verifiedProject], total: 1, page: 1, page_size: 100 });
    mockScans.createScan.mockResolvedValue(scanResponse);
    mockScans.getScan.mockResolvedValue({ ...scanResponse, status: 'queued' });

    renderRoute('/scanner');
    await screen.findByRole('option', { name: /Verified Site/ });
    await user.click(screen.getByRole('checkbox'));
    await user.click(screen.getByRole('button', { name: 'Start scan' }));
    expect(await screen.findByText('Queued (waiting for worker).')).toBeInTheDocument();

    await vi.advanceTimersByTimeAsync(31_000);
    expect(await screen.findByText(/Is the worker running\?/)).toBeInTheDocument();
  });

  it('handles create errors 403/409/429/422', async () => {
    const user = userEvent.setup();
    mockProjects.listProjects.mockResolvedValue({ items: [verifiedProject], total: 1, page: 1, page_size: 100 });

    mockScans.createScan.mockRejectedValueOnce(new ApiError({ status: 403, code: 'DOMAIN_NOT_VERIFIED', message: 'Verify this domain first.' }));
    renderRoute('/scanner');
    await screen.findByRole('option', { name: /Verified Site/ });
    await user.click(screen.getByRole('checkbox'));
    await user.click(screen.getByRole('button', { name: 'Start scan' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Verify this domain before scanning.');

    mockScans.createScan.mockRejectedValueOnce(new ApiError({ status: 409, code: 'SCAN_ALREADY_ACTIVE', message: 'active' }));
    await user.click(screen.getByRole('button', { name: 'Start scan' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('already active');

    mockScans.createScan.mockRejectedValueOnce(new ApiError({ status: 429, code: 'RATE_LIMITED', message: 'rate', retryAfter: 7 }));
    await user.click(screen.getByRole('button', { name: 'Start scan' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('7 seconds');

    mockScans.createScan.mockRejectedValueOnce(new ApiError({ status: 422, code: 'VALIDATION_ERROR', message: 'Bad path', fields: { path: 'Bad path' } }));
    await user.click(screen.getByRole('button', { name: 'Start scan' }));
    expect((await screen.findAllByText('Bad path')).length).toBeGreaterThanOrEqual(1);
  });
});

describe('Scans list Stage 6.4', () => {
  it('shows loading, error, empty, and data states with filters/sort/pagination', async () => {
    const user = userEvent.setup();
    mockProjects.listProjects.mockResolvedValue({ items: [verifiedProject], total: 1, page: 1, page_size: 100 });

    mockScans.listScans.mockImplementationOnce(() => new Promise(() => {}));
    renderRoute('/scans');
    expect(await screen.findByRole('heading', { name: 'Scan History' })).toBeInTheDocument();

    cleanup();
    mockProjects.listProjects.mockResolvedValue({ items: [verifiedProject], total: 1, page: 1, page_size: 100 });
    mockScans.listScans.mockReset();
    mockScans.listScans.mockRejectedValueOnce(new ApiError({ status: 500, code: 'INTERNAL', message: 'boom' }));
    renderRoute('/scans');
    expect(await screen.findByRole('alert')).toHaveTextContent('boom');
    mockScans.listScans.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 });
    await user.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(mockScans.listScans).toHaveBeenCalledTimes(2));

    cleanup();
    mockProjects.listProjects.mockResolvedValue({ items: [verifiedProject], total: 1, page: 1, page_size: 100 });
    mockScans.listScans.mockReset();
    mockScans.listScans.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 });
    renderRoute('/scans');
    expect(await screen.findByText('No scans found')).toBeInTheDocument();

    cleanup();
    mockProjects.listProjects.mockResolvedValue({ items: [verifiedProject], total: 1, page: 1, page_size: 100 });
    mockScans.listScans.mockReset();
    mockScans.listScans.mockResolvedValue({ items: [scanDetailCompleted], total: 21, page: 1, page_size: 20 });
    renderRoute('/scans');
    expect(await screen.findByText('s1')).toBeInTheDocument();
    expect(screen.getByText('Page 1 of 2 (21 total)')).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText('Status'), 'completed');
    await waitFor(() => expect(mockScans.listScans).toHaveBeenCalledWith(expect.objectContaining({ status: 'completed', page: 1 })));
    await user.selectOptions(screen.getByLabelText('Sort'), 'created_at');
    await waitFor(() => expect(mockScans.listScans).toHaveBeenCalledWith(expect.objectContaining({ sort: 'created_at' })));
  });
});

describe('Scan detail Stage 6.4', () => {
  it('renders 13 checks with neutral titles, fixed reasons, findings, severity counts, and project name link', async () => {
    mockScans.getScan.mockResolvedValue(scanDetailCompleted);
    renderRoute('/scans/s1');

    expect(await screen.findByRole('heading', { name: 'Scan detail' })).toBeInTheDocument();
    expect(await screen.findByText('Severity counts')).toBeInTheDocument();
    expect(screen.getByText('Checks')).toBeInTheDocument();
    expect(screen.getAllByRole('row').length).toBeGreaterThanOrEqual(14); // header + 13
    for (const id of ['TLS-001','TLS-002','TLS-003','HDR-001','HDR-002','HDR-003','HDR-004','HDR-005','CKE-001','CKE-002','CKE-003','INF-001','INF-002']) {
      expect(screen.getAllByText(id).length).toBeGreaterThanOrEqual(1);
    }
    // Neutral titles
    expect(screen.getAllByText('HSTS').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Certificate expiry').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Content-Security-Policy').length).toBeGreaterThanOrEqual(1);
    // Fixed reason for failed check (from fixed message, not scanned text)
    expect(screen.getByText('Failed: a valid Strict-Transport-Security header is missing.')).toBeInTheDocument();
    // Evidence and fix advice
    expect(screen.getByText('Missing Strict-Transport-Security header')).toBeInTheDocument();
    expect(screen.getByText(/Add a Strict-Transport-Security header/)).toBeInTheDocument();
    // Project name link
    const projectLink = await screen.findByRole('link', { name: 'Verified Site' });
    expect(projectLink).toHaveAttribute('href', '/projects/p1');
  });

  it('shows friendly scan error message and no raw code', async () => {
    mockScans.getScan.mockResolvedValue({ ...scanDetailCompleted, status: 'failed', progress: 100, error_code: 'REVERIFY_FAILED', checks: [], findings: [] });
    renderRoute('/scans/s1');
    expect(await screen.findByText(/We could not re-verify your domain/)).toBeInTheDocument();
    expect(screen.queryByText('REVERIFY_FAILED')).not.toBeInTheDocument();
  });

  it('shows fixed reasons for skipped and error check rows', async () => {
    mockScans.getScan.mockResolvedValue({
      ...scanDetailCompleted,
      checks: [
        { check_id: 'TLS-001', outcome: 'error' },
        { check_id: 'TLS-002', outcome: 'skipped' },
        { check_id: 'TLS-003', outcome: 'passed' },
        { check_id: 'HDR-001', outcome: 'skipped' },
        { check_id: 'HDR-002', outcome: 'skipped' },
        { check_id: 'HDR-003', outcome: 'skipped' },
        { check_id: 'HDR-004', outcome: 'skipped' },
        { check_id: 'HDR-005', outcome: 'skipped' },
        { check_id: 'CKE-001', outcome: 'skipped' },
        { check_id: 'CKE-002', outcome: 'skipped' },
        { check_id: 'CKE-003', outcome: 'skipped' },
        { check_id: 'INF-001', outcome: 'skipped' },
        { check_id: 'INF-002', outcome: 'error' },
      ],
      findings: [],
    });
    renderRoute('/scans/s1');
    expect(await screen.findByText('Error: the TLS check could not be completed.')).toBeInTheDocument();
    expect(await screen.findByText('Skipped: certificate expiry could not be determined.')).toBeInTheDocument();
    expect(screen.getAllByText('Skipped: certificate problem, HTTPS not checked.').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('Error: security.txt could not be checked.')).toBeInTheDocument();
  });

  it('polls while queued and handles 404', async () => {
    mockScans.getScan.mockResolvedValue({ ...scanResponse, status: 'queued', checks: [], findings: [] });
    renderRoute('/scans/s1');
    expect(await screen.findByText(/This page will update automatically/)).toBeInTheDocument();

    cleanup();
    mockScans.getScan.mockReset();
    mockScans.getScan.mockRejectedValueOnce(new ApiError({ status: 404, code: 'NOT_FOUND', message: 'Not found.' }));
    renderRoute('/scans/missing');
    expect(await screen.findByRole('alert')).toHaveTextContent('Scan not found.');
  });
});
