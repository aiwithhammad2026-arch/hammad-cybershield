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

vi.mock('../api/auth', () => mockAuth);
vi.mock('../api/projects', () => mockProjects);

import { routes } from '../router';
import { SessionProvider } from '../lib/session';
import { ApiError } from '../api/client';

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

const project = {
  id: 'p1',
  name: 'My Site',
  domain: 'example.com',
  verification_token: 'tok123',
  verified_at: null,
  created_at: '2026-12-01T00:00:00Z',
  last_scan_at: null,
  risk: null,
};

beforeEach(() => {
  window.localStorage.clear();
  mockAuth.getSession.mockReset();
  mockAuth.getSession.mockResolvedValue(signedIn);
  Object.values(mockProjects).forEach((fn) => (fn as ReturnType<typeof vi.fn>).mockReset());
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('Projects Stage 5', () => {
  it('lists projects with search, verified filter and pagination', async () => {
    const user = userEvent.setup();
    mockProjects.listProjects.mockResolvedValue({
      items: [project],
      total: 21,
      page: 1,
      page_size: 20,
    });

    renderRoute('/projects');
    expect(await screen.findByRole('heading', { name: 'Projects' })).toBeInTheDocument();
    expect(await screen.findByText('My Site')).toBeInTheDocument();
    expect(screen.getByText('example.com')).toBeInTheDocument();
    expect(screen.getByText('Page 1 of 2 (21 total)')).toBeInTheDocument();

    await user.type(screen.getByLabelText('Search'), 'example');
    await user.click(screen.getByRole('button', { name: 'Search' }));
    await waitFor(() => expect(mockProjects.listProjects).toHaveBeenCalledWith(expect.objectContaining({ q: 'example', page: 1 })));

    await user.selectOptions(screen.getByLabelText('Verified'), 'verified');
    await waitFor(() => expect(mockProjects.listProjects).toHaveBeenCalledWith(expect.objectContaining({ verified: true, page: 1 })));
  });

  it('shows loading, empty and error states', async () => {
    const user = userEvent.setup();
    mockProjects.listProjects.mockImplementationOnce(() => new Promise(() => {}));
    renderRoute('/projects');
    expect(await screen.findByRole('heading', { name: 'Projects' })).toBeInTheDocument();
    // loading skeleton renders (no project text)
    expect(screen.queryByText('No projects yet')).not.toBeInTheDocument();

    cleanup();
    mockProjects.listProjects.mockReset();
    mockProjects.listProjects.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 });
    renderRoute('/projects');
    expect(await screen.findByText('No projects yet')).toBeInTheDocument();

    cleanup();
    mockProjects.listProjects.mockReset();
    mockProjects.listProjects.mockRejectedValueOnce(new Error('boom'));
    renderRoute('/projects');
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load projects.');
    mockProjects.listProjects.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 });
    await user.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(mockProjects.listProjects).toHaveBeenCalledTimes(2));
  });

  it('creates project and shows field/409/invalid domain errors', async () => {
    const user = userEvent.setup();
    mockProjects.listProjects.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 });
    mockProjects.createProject.mockRejectedValueOnce(new ApiError({ status: 409, code: 'PROJECT_EXISTS', message: 'Project already exists.' }));
    renderRoute('/projects');
    await screen.findByRole('heading', { name: 'Projects' });

    await user.type(screen.getByLabelText('Project name'), 'My Site');
    await user.type(screen.getByLabelText('Domain'), 'example.com');
    await user.click(screen.getByRole('button', { name: 'Create project' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('already exists');

    mockProjects.createProject.mockRejectedValueOnce(new ApiError({ status: 400, code: 'INVALID_TARGET', message: 'Invalid domain.' }));
    await user.click(screen.getByRole('button', { name: 'Create project' }));
    expect(await screen.findByText('Enter a valid domain.')).toBeInTheDocument();

    mockProjects.createProject.mockRejectedValueOnce(new ApiError({ status: 422, code: 'VALIDATION_ERROR', message: 'Validation failed.', fields: { name: 'This field is required.' } }));
    await user.click(screen.getByRole('button', { name: 'Create project' }));
    expect(await screen.findByText('This field is required.')).toBeInTheDocument();
  });

  it('disables create button while submitting (no double submit)', async () => {
    const user = userEvent.setup();
    mockProjects.listProjects.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 });
    let resolveCreate: (v: unknown) => void = () => {};
    mockProjects.createProject.mockImplementation(() => new Promise((r) => { resolveCreate = r; }));
    renderRoute('/projects');
    await screen.findByRole('heading', { name: 'Projects' });
    await user.type(screen.getByLabelText('Project name'), 'My Site');
    await user.type(screen.getByLabelText('Domain'), 'example.com');
    await user.click(screen.getByRole('button', { name: 'Create project' }));
    expect(screen.getByRole('button', { name: 'Creating...' })).toBeDisabled();
    resolveCreate(project);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Create project' })).toBeEnabled());
  });

  it('shows project detail and domain is not editable', async () => {
    mockProjects.getProject.mockResolvedValue({ project, trend: [] });
    renderRoute('/projects/p1');
    expect(await screen.findByRole('heading', { name: 'My Site' })).toBeInTheDocument();
    expect(screen.getAllByText(/example\.com/).length).toBeGreaterThan(0);
    expect(screen.queryByLabelText('Domain')).not.toBeInTheDocument();
    expect(screen.getAllByText(/domain cannot be edited/i).length).toBeGreaterThan(0);
  });

  it('renames project and shows rename field error', async () => {
    const user = userEvent.setup();
    mockProjects.getProject.mockResolvedValue({ project, trend: [] });
    mockProjects.updateProject.mockRejectedValueOnce(new ApiError({ status: 422, code: 'VALIDATION_ERROR', message: 'Validation failed.', fields: { name: 'This field is required.' } }));
    renderRoute('/projects/p1');
    await screen.findByRole('heading', { name: 'My Site' });

    const nameInput = screen.getByLabelText('Project name');
    await user.clear(nameInput);
    await user.type(nameInput, '   ');
    await user.click(screen.getByRole('button', { name: 'Save name' }));
    expect(await screen.findByText('Enter a project name.')).toBeInTheDocument();
    expect(mockProjects.updateProject).not.toHaveBeenCalled();

    mockProjects.updateProject.mockResolvedValue({ ...project, name: 'Renamed' });
    await user.clear(nameInput);
    await user.type(nameInput, 'Renamed');
    await user.click(screen.getByRole('button', { name: 'Save name' }));
    await waitFor(() => expect(mockProjects.updateProject).toHaveBeenCalledWith('p1', { name: 'Renamed' }));
  });

  it('deletes project with confirmation', async () => {
    const user = userEvent.setup();
    mockProjects.getProject.mockResolvedValue({ project, trend: [] });
    mockProjects.deleteProject.mockResolvedValue(undefined);
    renderRoute('/projects/p1');
    await screen.findByRole('heading', { name: 'My Site' });

    await user.click(screen.getByRole('button', { name: 'Delete project' }));
    expect(screen.getByRole('alertdialog', { name: 'Confirm delete project' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('alertdialog', { name: 'Confirm delete project' })).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Delete project' }));
    await user.click(screen.getByRole('button', { name: 'Confirm delete' }));
    await waitFor(() => expect(mockProjects.deleteProject).toHaveBeenCalledWith('p1'));
  });

  it('shows verification instructions with two distinct values and copy buttons', async () => {
    mockProjects.getProject.mockResolvedValue({ project, trend: [] });
    renderRoute('/projects/p1');
    await screen.findByRole('heading', { name: 'My Site' });

    expect(screen.getByText('cybershield-verify=tok123')).toBeInTheDocument();
    expect(screen.getByText('https://example.com/.well-known/cybershield.txt')).toBeInTheDocument();
    // token shown separately for file contents
    expect(screen.getAllByText('tok123').length).toBeGreaterThan(0);
    expect(screen.getByRole('button', { name: 'Copy value' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy URL' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy token' })).toBeInTheDocument();
  });

  it('shows verified:false message and 429 wait time', async () => {
    const user = userEvent.setup();
    mockProjects.getProject.mockResolvedValue({ project, trend: [] });
    mockProjects.verifyProject.mockResolvedValueOnce({ verified: false, method: 'dns', message: 'Verification token not found.' });
    renderRoute('/projects/p1');
    await screen.findByRole('heading', { name: 'My Site' });

    await user.click(screen.getByRole('button', { name: 'Verify with DNS' }));
    expect(await screen.findByText('Verification token not found.')).toBeInTheDocument();

    mockProjects.verifyProject.mockRejectedValueOnce(new ApiError({ status: 429, code: 'RATE_LIMITED', message: 'Too many verification attempts. Try again later.', retryAfter: 60 }));
    await user.click(screen.getByRole('button', { name: 'Verify with file' }));
    expect(await screen.findByText(/Please wait 60 seconds/)).toBeInTheDocument();
  });

  it('shows not found for missing project', async () => {
    mockProjects.getProject.mockRejectedValue(new ApiError({ status: 404, code: 'NOT_FOUND', message: 'Not found.' }));
    renderRoute('/projects/missing');
    expect(await screen.findByText('Project not found.')).toBeInTheDocument();
  });

  it('shows plain messages for empty or spaces-only create fields', async () => {
    const user = userEvent.setup();
    mockProjects.listProjects.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 });
    renderRoute('/projects');
    await screen.findByRole('heading', { name: 'Projects' });

    await user.type(screen.getByLabelText('Project name'), '   ');
    await user.type(screen.getByLabelText('Domain'), '   ');
    await user.click(screen.getByRole('button', { name: 'Create project' }));

    expect(await screen.findByText('Enter a project name.')).toBeInTheDocument();
    expect(screen.getByText('Enter a domain.')).toBeInTheDocument();
    expect(mockProjects.createProject).not.toHaveBeenCalled();
  });

  it('shows plain message for empty or spaces-only rename', async () => {
    const user = userEvent.setup();
    mockProjects.getProject.mockResolvedValue({ project, trend: [] });
    renderRoute('/projects/p1');
    await screen.findByRole('heading', { name: 'My Site' });

    const nameInput = screen.getByLabelText('Project name');
    await user.clear(nameInput);
    await user.type(nameInput, '   ');
    await user.click(screen.getByRole('button', { name: 'Save name' }));

    expect(await screen.findByText('Enter a project name.')).toBeInTheDocument();
    expect(mockProjects.updateProject).not.toHaveBeenCalled();
  });
});
