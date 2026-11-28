import { afterEach, describe, expect, it, vi } from 'vitest';

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetModules();
  vi.restoreAllMocks();
});

describe('api client stage 2', () => {
  it('sends X-CSRF-Token on state-changing requests and parses API error format', async () => {
    vi.stubEnv('VITE_API_MODE', 'real');
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        status: 429,
        headers: new Headers({ 'Retry-After': '30' }),
        json: async () => ({ error: { code: 'RATE_LIMITED', message: 'Too many requests. Try again later.' } }),
      })
      .mockResolvedValueOnce({ ok: true, status: 204, json: async () => ({}) })
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ ok: true }) });
    vi.stubGlobal('fetch', fetchMock);

    const { apiRequest, setCsrfToken } = await import('../api/client');
    setCsrfToken('csrf-abc');

    await expect(
      apiRequest('/api/v1/auth/login', { method: 'POST', body: { email: 'a@b.com', password: 'x' } }),
    ).rejects.toMatchObject({ status: 429, code: 'RATE_LIMITED', retryAfter: 30 });

    const [, postInit] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect((postInit.headers as Record<string, string>)['X-CSRF-Token']).toBe('csrf-abc');
    expect((postInit.headers as Record<string, string>)['Content-Type']).toBe('application/json');

    await apiRequest('/api/v1/me/password', { method: 'POST', body: { current_password: 'a', new_password: 'b' } });
    const [, post2Init] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect((post2Init.headers as Record<string, string>)['X-CSRF-Token']).toBe('csrf-abc');

    await apiRequest('/api/v1/auth/session');
    const [, getInit] = fetchMock.mock.calls[2] as [string, RequestInit];
    const getHeaders = (getInit.headers as Record<string, string> | undefined) ?? {};
    expect(getHeaders['X-CSRF-Token']).toBeUndefined();
  });

  it('isApiError identifies ApiError and parsed fields', async () => {
    vi.stubEnv('VITE_API_MODE', 'real');
    const { ApiError, isApiError } = await import('../api/client');
    const err = new ApiError({ status: 400, code: 'TOKEN_INVALID', message: 'bad', retryAfter: 5 });
    expect(isApiError(err)).toBe(true);
    expect(err.code).toBe('TOKEN_INVALID');
    expect(err.retryAfter).toBe(5);
    expect(isApiError(new Error('x'))).toBe(false);
  });

  it('parses error.fields from API error body (real API string arrays)', async () => {
    vi.stubEnv('VITE_API_MODE', 'real');
    const fetchMock = vi.fn().mockResolvedValueOnce({
      ok: false,
      status: 422,
      headers: new Headers(),
      json: async () => ({ error: { code: 'VALIDATION_ERROR', message: 'Validation failed.', fields: { email: ['Invalid email address.'] } } }),
    });
    vi.stubGlobal('fetch', fetchMock);
    const { apiRequest, isApiError } = await import('../api/client');
    const err = await apiRequest('/api/v1/auth/register', { method: 'POST', body: {} }).catch((e: unknown) => e);
    expect(isApiError(err)).toBe(true);
    if (isApiError(err)) {
      expect(err.fields).toEqual({ email: 'Invalid email address.' });
    }
  });
});
