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

const baseNotif = {
  id: 'n1',
  type: 'scan_completed',
  payload: { scan_id: 's1', project_id: 'p1', status: 'completed', new_findings_count: 0, critical_count: 0, high_count: 0 },
  read_at: null,
  created_at: '2026-12-05T10:00:00Z',
};

beforeEach(() => {
  vi.clearAllMocks();
  mockAuth.getSession.mockResolvedValue(signedIn);
  mockNotifications.getUnreadCount.mockResolvedValue({ unread_count: 2 });
  mockNotifications.markNotificationRead.mockResolvedValue({ ...baseNotif, read_at: '2026-12-05T10:05:00Z' });
  mockNotifications.markAllNotificationsRead.mockResolvedValue(undefined);
});

afterEach(() => {
  cleanup();
});

describe('Stage 8.3 notifications', () => {
  it('shows bell badge with unread count', async () => {
    mockNotifications.listNotifications.mockResolvedValue({
      items: [baseNotif],
      total: 1,
      page: 1,
      page_size: 20,
      unread_count: 2,
    });

    renderRoute('/notifications');

    const bell = await screen.findByRole('link', { name: /Notifications, 2 unread/i });
    expect(bell).toBeInTheDocument();
    expect(bell).toHaveTextContent('2');
  });

  it('renders friendly notification text and links', async () => {
    mockNotifications.listNotifications.mockResolvedValue({
      items: [
        baseNotif,
        {
          id: 'n2',
          type: 'scan_failed',
          payload: { scan_id: 's2', project_id: 'p1', status: 'failed', new_findings_count: 0, critical_count: 0, high_count: 0 },
          read_at: '2026-12-05T10:01:00Z',
          created_at: '2026-12-05T10:01:00Z',
        },
        {
          id: 'n3',
          type: 'new_findings',
          payload: { scan_id: 's3', project_id: 'p1', status: 'completed', new_findings_count: 3, critical_count: 1, high_count: 2 },
          read_at: null,
          created_at: '2026-12-05T10:02:00Z',
        },
      ],
      total: 3,
      page: 1,
      page_size: 20,
      unread_count: 2,
    });

    renderRoute('/notifications');

    expect(await screen.findByText('Scan completed')).toBeInTheDocument();
    expect(screen.getByText('Scan failed')).toBeInTheDocument();
    expect(screen.getByText('New findings detected')).toBeInTheDocument();
    expect(screen.getByText(/3 new critical\/high findings \(1 critical, 2 high\)/i)).toBeInTheDocument();
    expect(screen.getAllByRole('link', { name: 'View scan' })[0]).toHaveAttribute('href', '/scans/s1');
  });

  it('marks a notification as read', async () => {
    mockNotifications.listNotifications
      .mockResolvedValueOnce({ items: [baseNotif], total: 1, page: 1, page_size: 20, unread_count: 1 })
      .mockResolvedValue({ items: [{ ...baseNotif, read_at: '2026-12-05T10:05:00Z' }], total: 1, page: 1, page_size: 20, unread_count: 0 });

    renderRoute('/notifications');

    const btn = await screen.findByRole('button', { name: /Mark notification Scan completed as read/i });
    await userEvent.click(btn);

    await waitFor(() => {
      expect(mockNotifications.markNotificationRead).toHaveBeenCalledWith('n1', { read: true });
    });
  });

  it('marks all notifications as read', async () => {
    mockNotifications.listNotifications
      .mockResolvedValueOnce({ items: [baseNotif], total: 1, page: 1, page_size: 20, unread_count: 1 })
      .mockResolvedValue({ items: [{ ...baseNotif, read_at: '2026-12-05T10:05:00Z' }], total: 1, page: 1, page_size: 20, unread_count: 0 });

    renderRoute('/notifications');

    const btn = await screen.findByRole('button', { name: 'Mark all as read' });
    await userEvent.click(btn);

    await waitFor(() => {
      expect(mockNotifications.markAllNotificationsRead).toHaveBeenCalled();
    });
  });

  it('falls back safely for unknown notification type', async () => {
    mockNotifications.listNotifications.mockResolvedValue({
      items: [{
        id: 'nx',
        type: 'something_future',
        payload: { scan_id: 's9', project_id: 'p9' },
        read_at: null,
        created_at: '2026-12-05T10:00:00Z',
      }],
      total: 1,
      page: 1,
      page_size: 20,
      unread_count: 1,
    });

    renderRoute('/notifications');

    expect(await screen.findByText('Notification')).toBeInTheDocument();
    expect(screen.getByText('You have a new notification.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'View scan' })).toHaveAttribute('href', '/scans/s9');
  });
});
