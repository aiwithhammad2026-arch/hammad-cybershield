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

const mockReports = vi.hoisted(() => ({
  listReports: vi.fn(),
  createReport: vi.fn(),
  deleteReport: vi.fn(),
  reportDownloadUrl: (id: string) => `/api/v1/reports/${id}/download`,
}));

const mockNotifications = vi.hoisted(() => ({
  listNotifications: vi.fn(),
  getUnreadCount: vi.fn(),
  markNotificationRead: vi.fn(),
  markAllNotificationsRead: vi.fn(),
}));

vi.mock('../api/auth', () => mockAuth);
vi.mock('../api/projects', () => mockProjects);
vi.mock('../api/scans', () => mockScans);
vi.mock('../api/reports', () => mockReports);
vi.mock('../api/notifications', () => mockNotifications);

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

const report = {
  id: 'r1',
  scan_id: 's1',
  file_name: 'report-r1.pdf',
  created_at: '2026-12-05T10:00:00Z',
};

const scanCompleted = {
  id: 's1',
  project_id: 'p1',
  path: '/',
  status: 'completed',
  progress: 100,
  cancel_requested: false,
  authorized_at: '2026-12-01T00:00:00Z',
  error_code: null,
  created_at: '2026-12-01T00:00:00Z',
  started_at: '2026-12-01T00:00:01Z',
  finished_at: '2026-12-01T00:00:02Z',
  heartbeat_at: null,
  checks: [],
  findings: [],
};

beforeEach(() => {
  vi.clearAllMocks();
  mockAuth.getSession.mockResolvedValue(signedIn);
  mockNotifications.getUnreadCount.mockResolvedValue({ unread_count: 0 });
  mockProjects.listProjects.mockResolvedValue({ items: [{ id: 'p1', name: 'My Project', domain: 'example.com' }], total: 1, page: 1, page_size: 100 });
  mockScans.getScan.mockResolvedValue(scanCompleted);
});

afterEach(() => {
  cleanup();
});

describe('Stage 8.3 reports', () => {
  it('shows reports list with date/project/file name and download link', async () => {
    mockReports.listReports.mockResolvedValue({ items: [report], total: 1, page: 1, page_size: 20 });

    renderRoute('/reports');

    expect(await screen.findByText('report-r1.pdf')).toBeInTheDocument();
    expect(screen.getByText('My Project')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Download' })).toHaveAttribute('href', '/api/v1/reports/r1/download');
    expect(screen.getByRole('link', { name: 's1' })).toHaveAttribute('href', '/scans/s1');
  });

  it('shows empty state when there are no reports', async () => {
    mockReports.listReports.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 });

    renderRoute('/reports');

    expect(await screen.findByText('No reports yet')).toBeInTheDocument();
  });

  it('shows error state and retries', async () => {
    mockReports.listReports
      .mockRejectedValueOnce(new ApiError({ status: 500, code: 'SERVER_ERROR', message: 'boom' }))
      .mockResolvedValueOnce({ items: [report], total: 1, page: 1, page_size: 20 });

    renderRoute('/reports');

    expect(await screen.findByText('boom')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('report-r1.pdf')).toBeInTheDocument();
  });

  it('confirms before deleting a report', async () => {
    mockReports.listReports.mockResolvedValue({ items: [report], total: 1, page: 1, page_size: 20 });
    mockReports.deleteReport.mockResolvedValue(undefined);

    renderRoute('/reports');

    expect(await screen.findByText('report-r1.pdf')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Delete' }));

    const dialog = await screen.findByRole('dialog', { name: 'Delete report?' });
    expect(within(dialog).getByText(/permanently delete/i)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Delete report' }));

    await waitFor(() => {
      expect(mockReports.deleteReport).toHaveBeenCalledWith('r1');
    });
  });

  it('generates report from completed scan and shows download link', async () => {
    mockReports.createReport.mockResolvedValue({ id: 'r2', scan_id: 's1', file_name: 'r2.pdf', created_at: '2026-12-05T10:00:00Z' });

    renderRoute('/scans/s1');

    const btn = await screen.findByRole('button', { name: 'Generate report' });
    await userEvent.click(btn);

    expect(await screen.findByText('Report generated.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Download r2\.pdf/i })).toHaveAttribute('href', '/api/v1/reports/r2/download');
    expect(mockReports.createReport).toHaveBeenCalledWith({ scan_id: 's1' });
  });

  it('shows friendly 409 message when scan not completed', async () => {
    mockReports.createReport.mockRejectedValue(new ApiError({ status: 409, code: 'SCAN_NOT_COMPLETED', message: 'Scan not completed.' }));

    renderRoute('/scans/s1');

    const btn = await screen.findByRole('button', { name: 'Generate report' });
    await userEvent.click(btn);

    expect(await screen.findByText(/not completed yet/i)).toBeInTheDocument();
  });

  it('shows friendly 429 message with retry time', async () => {
    mockReports.createReport.mockRejectedValue(
      new ApiError({ status: 429, code: 'RATE_LIMITED', message: 'Rate limited.', retryAfter: 120 }),
    );

    renderRoute('/scans/s1');

    const btn = await screen.findByRole('button', { name: 'Generate report' });
    await userEvent.click(btn);

    expect(await screen.findByText(/report limit/i)).toBeInTheDocument();
    expect(screen.getByText(/2 minutes/i)).toBeInTheDocument();
  });

  it('redirects to sign-in on 401 during report generation', async () => {
    mockAuth.getSession
      .mockResolvedValueOnce(signedIn)
      .mockResolvedValue({ user: null, csrf_token: '', registration_open: false, email_enabled: false });
    mockReports.createReport.mockRejectedValue(
      new ApiError({ status: 401, code: 'NOT_SIGNED_IN', message: 'Not signed in.' }),
    );

    const { router } = renderRoute('/scans/s1');

    const btn = await screen.findByRole('button', { name: 'Generate report' });
    await userEvent.click(btn);

    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/login');
    });
  });
});
