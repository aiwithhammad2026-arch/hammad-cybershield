import type { components } from '../schema';

type RequestOptions = { method?: string; body?: unknown };
type User = components['schemas']['UserPublic'];
type SessionResponse = components['schemas']['SessionResponse'];

const DEMO_USER: User = {
  id: 'demo-user',
  email: 'demo@example.com',
  name: 'Demo User',
};

function hasDemoSession(): boolean {
  try {
    return window.localStorage.getItem('cs-demo-session') === '1';
  } catch {
    return false;
  }
}

function setDemoSession(value: boolean): void {
  try {
    if (value) window.localStorage.setItem('cs-demo-session', '1');
    else window.localStorage.removeItem('cs-demo-session');
  } catch {
    // ignore
  }
}

function nowIso(): string {
  return new Date().toISOString();
}

function sessionResponse(): SessionResponse {
  const signedIn = hasDemoSession();
  return {
    user: signedIn ? DEMO_USER : null,
    csrf_token: 'demo-csrf-token',
    registration_open: false,
    email_enabled: false,
  };
}

function notImplemented(): never {
  throw new Error('Mock endpoint not implemented');
}

export async function mockApi<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = (options.method ?? 'GET').toUpperCase();

  if (path === '/api/v1/auth/session' && method === 'GET') return sessionResponse() as T;
  if (path === '/api/v1/auth/demo-enter' && method === 'POST') {
    setDemoSession(true);
    return { user: DEMO_USER } as T;
  }
  if (path === '/api/v1/auth/logout' && method === 'POST') {
    setDemoSession(false);
    return undefined as T;
  }

  // Demo mode: do not collect/store passwords; auth actions are not real.
  if (path.startsWith('/api/v1/auth/') && ['POST'].includes(method)) {
    return { error: { code: 'NOT_IMPLEMENTED', message: 'Demo mode: this action is not available.' } } as T;
  }

  if (path === '/api/v1/health' && method === 'GET') return { status: 'ok' } as T;

  if (path === '/api/v1/me' && method === 'GET') {
    return {
      id: DEMO_USER.id,
      email: DEMO_USER.email,
      name: DEMO_USER.name,
      theme: 'dark',
      notify_scan: true,
      notify_findings: true,
    } as T;
  }
  if (path === '/api/v1/me/sessions' && method === 'GET') {
    return {
      items: [
        {
          id: 'sess-demo',
          user_agent: 'Demo browser session',
          created_at: nowIso(),
          last_seen_at: nowIso(),
          expires_at: nowIso(),
          current: true,
        },
      ],
    } as T;
  }

  if (path === '/api/v1/dashboard/summary' && method === 'GET') {
    return {
      totals: { projects: 1, scans: 1, findings: 2 },
      open_critical: 0,
      open_high: 1,
      resolved: 0,
      severity: { critical: 0, high: 1, medium: 1, low: 0, info: 0 },
      recent_scans: [
        { id: 'scan-1', project_id: 'proj-1', project_name: 'Example Site', status: 'completed', created_at: nowIso(), finished_at: nowIso(), findings_count: 2 },
      ],
      projects: [
        { id: 'proj-1', name: 'Example Site', domain: 'example.com', open_findings: 2, last_scan_status: 'completed', last_scan_at: nowIso() },
      ],
      events: [
        { type: 'scan_completed', at: nowIso(), message: 'Scan completed for Example Site', project_id: 'proj-1', finding_id: null, scan_id: 'scan-1' },
      ],
      trend: [
        { scan_id: 'scan-1', project_id: 'proj-1', project_name: 'Example Site', finished_at: nowIso(), findings_seen: 2 },
      ],
    } as T;
  }

  if (path.startsWith('/api/v1/projects') && method === 'GET' && !path.match(/\/projects\/[^/]+/)) {
    return {
      items: [
        {
          id: 'proj-1',
          name: 'Example Site',
          domain: 'example.com',
          verification_token: 'cybershield-verify-demo',
          verified_at: nowIso(),
          created_at: nowIso(),
          last_scan_at: nowIso(),
          risk: 'medium',
        },
      ],
      total: 1,
      page: 1,
      page_size: 20,
    } as T;
  }
  if (path.match(/^\/api\/v1\/projects\/[^/]+$/) && method === 'GET') {
    return {
      project: {
        id: 'proj-1',
        name: 'Example Site',
        domain: 'example.com',
        verification_token: 'cybershield-verify-demo',
        verified_at: nowIso(),
        created_at: nowIso(),
        last_scan_at: nowIso(),
        risk: 'medium',
      },
      trend: [{ date: nowIso().slice(0, 10), open: 2, resolved: 0 }],
    } as T;
  }

  if (path === '/api/v1/scans' && method === 'POST') {
    const body = (options.body ?? {}) as { project_id?: string; path?: string };
    return {
      id: 'scan-demo-new',
      project_id: body.project_id ?? 'proj-1',
      path: body.path ?? '/',
      status: 'queued',
      progress: 0,
      cancel_requested: false,
      authorized_at: nowIso(),
      error_code: null,
      created_at: nowIso(),
      started_at: null,
      finished_at: null,
      heartbeat_at: null,
    } as T;
  }
  if (path.match(/^\/api\/v1\/scans\/[^/]+\/cancel$/) && method === 'POST') {
    const id = path.split('/')[4];
    return {
      id,
      project_id: 'proj-1',
      path: '/',
      status: 'cancelled',
      progress: 0,
      cancel_requested: true,
      authorized_at: nowIso(),
      error_code: null,
      created_at: nowIso(),
      started_at: nowIso(),
      finished_at: nowIso(),
      heartbeat_at: nowIso(),
    } as T;
  }
  if (path.startsWith('/api/v1/scans') && method === 'GET' && !path.match(/\/scans\/[^/]+/)) {
    const url = new URL(path, 'http://localhost');
    const status = url.searchParams.get('status');
    const projectId = url.searchParams.get('project_id');
    const all = [
      {
        id: 'scan-1',
        project_id: 'proj-1',
        path: '/',
        status: 'completed',
        progress: 100,
        cancel_requested: false,
        authorized_at: nowIso(),
        error_code: null,
        created_at: nowIso(),
        started_at: nowIso(),
        finished_at: nowIso(),
        heartbeat_at: nowIso(),
      },
    ] as Array<Record<string, unknown>>;
    const filtered = all.filter((s) => (!status || s.status === status) && (!projectId || s.project_id === projectId));
    return {
      items: filtered,
      total: filtered.length,
      page: Number(url.searchParams.get('page') ?? '1'),
      page_size: Number(url.searchParams.get('page_size') ?? '20'),
    } as T;
  }
  if (path.match(/^\/api\/v1\/scans\/[^/]+$/) && method === 'GET') {
    return {
      id: 'scan-1',
      project_id: 'proj-1',
      path: '/',
      status: 'completed',
      progress: 100,
      cancel_requested: false,
      authorized_at: nowIso(),
      error_code: null,
      created_at: nowIso(),
      started_at: nowIso(),
      finished_at: nowIso(),
      heartbeat_at: nowIso(),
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
          id: 'finding-1',
          project_id: 'proj-1',
          check_id: 'HDR-001',
          endpoint: 'https://example.com/',
          subject: 'strict-transport-security',
          category: 'headers',
          severity: 'medium',
          confidence: 'high',
          status: 'open',
          first_seen_at: nowIso(),
          last_seen_at: nowIso(),
          evidence: 'Missing Strict-Transport-Security header AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        },
      ],
    } as T;
  }

  if (path.startsWith('/api/v1/findings') && method === 'GET' && !path.match(/\/findings\/[^/]+/)) {
    return {
      items: [
        {
          id: 'finding-1',
          project_id: 'proj-1',
          check_id: 'HDR-001',
          endpoint: 'https://example.com/',
          subject: '',
          category: 'headers',
          severity: 'medium',
          confidence: 'high',
          status: 'open',
          status_reason: null,
          first_seen_at: nowIso(),
          last_seen_at: nowIso(),
        },
        {
          id: 'finding-2',
          project_id: 'proj-1',
          check_id: 'TLS-002',
          endpoint: 'https://example.com/',
          subject: '',
          category: 'tls',
          severity: 'high',
          confidence: 'high',
          status: 'open',
          status_reason: null,
          first_seen_at: nowIso(),
          last_seen_at: nowIso(),
        },
      ],
      total: 2,
      page: 1,
      page_size: 20,
    } as T;
  }
  if (path.match(/^\/api\/v1\/findings\/[^/]+$/) && method === 'GET') {
    return {
      id: 'finding-1',
      project_id: 'proj-1',
      check_id: 'HDR-001',
      endpoint: 'https://example.com/',
      subject: '',
      category: 'headers',
      severity: 'medium',
      confidence: 'high',
      status: 'open',
      status_reason: null,
      first_seen_at: nowIso(),
      last_seen_at: nowIso(),
      evidence: 'Strict-Transport-Security header not present. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      remediation: 'Add HSTS header on HTTPS responses.',
      occurrences: [
        { scan_id: 'scan-1', scan_created_at: nowIso(), scan_path: '/', evidence: 'Strict-Transport-Security header not present. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' },
      ],
    } as T;
  }

  if (path.match(/^\/api\/v1\/findings\/[^/]+$/) && method === 'PATCH') {
    const body = (options.body ?? {}) as { status?: string; reason?: string | null };
    return {
      id: 'finding-1',
      project_id: 'proj-1',
      check_id: 'HDR-001',
      endpoint: 'https://example.com/',
      subject: '',
      category: 'headers',
      severity: 'medium',
      confidence: 'high',
      status: body.status ?? 'open',
      status_reason: body.status === 'open' ? null : (body.reason ?? null),
      first_seen_at: nowIso(),
      last_seen_at: nowIso(),
      evidence: 'Strict-Transport-Security header not present. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      remediation: 'Add HSTS header on HTTPS responses.',
      occurrences: [
        { scan_id: 'scan-1', scan_created_at: nowIso(), scan_path: '/', evidence: 'Strict-Transport-Security header not present. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' },
      ],
    } as T;
  }

  if (path === '/api/v1/reports' && method === 'GET') {
    return { items: [], total: 0, page: 1, page_size: 20 } as T;
  }
  if (path === '/api/v1/reports' && method === 'POST') {
    const body = (options.body ?? {}) as { scan_id?: string };
    return {
      id: 'report-demo-1',
      scan_id: body.scan_id ?? 'scan-1',
      file_name: 'report-demo-1.pdf',
      created_at: nowIso(),
    } as T;
  }
  if (/^\/api\/v1\/reports\/.+/.test(path) && method === 'DELETE') {
    return undefined as T;
  }
  if (path.startsWith('/api/v1/notifications') && method === 'GET' && path.includes('unread-count')) {
    return { unread_count: 1 } as T;
  }
  if (path.startsWith('/api/v1/notifications') && method === 'GET') {
    return {
      items: [
        {
          id: 'n1',
          type: 'scan_completed',
          payload: { scan_id: 'scan-1', project_id: 'proj-1', status: 'completed', new_findings_count: 0, critical_count: 0, high_count: 0 },
          read_at: null,
          created_at: nowIso(),
        },
      ],
      total: 1,
      page: 1,
      page_size: 20,
      unread_count: 1,
    } as T;
  }
  if (/^\/api\/v1\/notifications\/.+\/read$/.test(path) && method === 'PATCH') {
    return {
      id: path.split('/')[4],
      type: 'scan_completed',
      payload: { scan_id: 'scan-1', project_id: 'proj-1', status: 'completed', new_findings_count: 0, critical_count: 0, high_count: 0 },
      read_at: nowIso(),
      created_at: nowIso(),
    } as T;
  }
  if (path === '/api/v1/notifications/read-all' && method === 'POST') {
    return undefined as T;
  }
  if (path === '/api/v1/assistant/status' && method === 'GET') {
    return { provider: 'none', available: false } as T;
  }
  if (path === '/api/v1/assistant/messages' && method === 'GET') {
    return { items: [] } as T;
  }

  if (path === '/api/v1/projects' && method === 'POST') {
    const body = (options.body ?? {}) as { name?: string; domain?: string };
    return {
      id: 'proj-demo-new',
      name: body.name ?? 'Demo Project',
      domain: body.domain ?? 'example.com',
      verification_token: 'cybershield-verify-demo-token',
      verified_at: null,
      created_at: nowIso(),
      last_scan_at: null,
      risk: null,
    } as T;
  }
  if (path.match(/^\/api\/v1\/projects\/[^/]+\/verify$/) && method === 'POST') {
    const body = (options.body ?? {}) as { method?: string };
    return {
      verified: false,
      method: body.method ?? 'dns',
      message: 'Demo mode: verification not performed against real DNS or files.',
    } as T;
  }
  if (path.match(/^\/api\/v1\/projects\/[^/]+$/) && method === 'PATCH') {
    const body = (options.body ?? {}) as { name?: string };
    return {
      id: 'proj-1',
      name: body.name ?? 'Example Site',
      domain: 'example.com',
      verification_token: 'cybershield-verify-demo',
      verified_at: nowIso(),
      created_at: nowIso(),
      last_scan_at: nowIso(),
      risk: 'medium',
    } as T;
  }
  if (path.match(/^\/api\/v1\/projects\/[^/]+$/) && method === 'DELETE') {
    return undefined as T;
  }

  if (method !== 'GET') {
    return { demo: true, message: 'Demo mode: action not performed.' } as T;
  }

  notImplemented();
}
