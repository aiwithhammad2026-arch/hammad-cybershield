import { IS_MOCK } from './env';
import { mockApi } from './mock/mock-api';

export type ApiErrorBody = {
  error?: {
    code?: string;
    message?: string;
    details?: unknown;
  };
};

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: unknown;
  readonly retryAfter: number | null;

  constructor(opts: {
    status: number;
    code: string;
    message: string;
    details?: unknown;
    retryAfter?: number | null;
  }) {
    super(opts.message);
    this.name = 'ApiError';
    this.status = opts.status;
    this.code = opts.code;
    this.details = opts.details;
    this.retryAfter = opts.retryAfter ?? null;
  }
}

export function isApiError(err: unknown): err is ApiError {
  return err instanceof ApiError;
}

let csrfToken = '';

export function setCsrfToken(token: string): void {
  csrfToken = token;
}

export function getCsrfToken(): string {
  return csrfToken;
}

type RequestOptions = {
  method?: string;
  body?: unknown;
  /** Skip CSRF header for state-changing requests (used only when explicitly needed). */
  skipCsrf?: boolean;
};

function isStateChanging(method: string): boolean {
  return method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE';
}

function parseRetryAfter(response: Response): number | null {
  const raw = response.headers.get('Retry-After');
  if (!raw) return null;
  const seconds = Number(raw);
  if (Number.isFinite(seconds) && seconds >= 0) return Math.floor(seconds);
  const date = Date.parse(raw);
  if (Number.isNaN(date)) return null;
  const delta = Math.ceil((date - Date.now()) / 1000);
  return delta > 0 ? delta : 0;
}

async function parseError(response: Response): Promise<ApiError> {
  let code = 'REQUEST_FAILED';
  let message = `Request failed (${response.status})`;
  let details: unknown;
  try {
    const data = (await response.json()) as ApiErrorBody;
    if (data && typeof data === 'object' && data.error && typeof data.error === 'object') {
      if (typeof data.error.code === 'string' && data.error.code) code = data.error.code;
      if (typeof data.error.message === 'string' && data.error.message) message = data.error.message;
      details = data.error.details;
    }
  } catch {
    // ignore parse failures; keep fallback message
  }
  return new ApiError({
    status: response.status,
    code,
    message,
    details,
    retryAfter: parseRetryAfter(response),
  });
}

async function realRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = (options.method ?? 'GET').toUpperCase();
  const headers: Record<string, string> = {};
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (!options.skipCsrf && isStateChanging(method) && csrfToken) {
    headers['X-CSRF-Token'] = csrfToken;
  }

  const response = await fetch(path, {
    method,
    headers: Object.keys(headers).length > 0 ? headers : undefined,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    credentials: 'include',
  });
  if (!response.ok) {
    throw await parseError(response);
  }
  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  if (IS_MOCK) {
    return mockApi<T>(path, options);
  }
  return realRequest<T>(path, options);
}
