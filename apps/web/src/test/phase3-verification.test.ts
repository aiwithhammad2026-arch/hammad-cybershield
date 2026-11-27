import { afterEach, describe, expect, it, vi } from 'vitest';

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetModules();
  vi.restoreAllMocks();
});

describe('phase 3 verification', () => {
  it('demo mode is off when VITE_API_MODE is unset', async () => {
    vi.stubEnv('VITE_API_MODE', '');
    const mod = await import('../api/env');
    expect(mod.IS_MOCK).toBe(false);
  });

  it('does not fall back to mock when real API fails', async () => {
    vi.stubEnv('VITE_API_MODE', 'real');
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('network down')));
    const { apiRequest } = await import('../api/client');
    await expect(apiRequest('/api/v1/auth/session')).rejects.toThrow('network down');
  });

  it('theme init survives blocked localStorage', async () => {
    const fs = await import('node:fs');
    const path = await import('node:path');
    const original = window.localStorage;
    Object.defineProperty(window, 'localStorage', {
      configurable: true,
      value: {
        getItem() {
          throw new Error('blocked');
        },
        setItem() {
          throw new Error('blocked');
        },
      },
    });
    const code = fs.readFileSync(path.resolve(process.cwd(), 'public/theme-init.js'), 'utf8');
    expect(() => eval(code)).not.toThrow();
    expect(document.documentElement.dataset.theme).toBe('dark');
    Object.defineProperty(window, 'localStorage', { configurable: true, value: original });
  });

  it('health client handles success and error', async () => {
    vi.stubEnv('VITE_API_MODE', 'real');
    const { getHealth } = await import('../api/health');
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, json: async () => ({ status: 'ok' }) }));
    await expect(getHealth()).resolves.toEqual({ status: 'ok' });

    vi.resetModules();
    vi.stubEnv('VITE_API_MODE', 'real');
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 500 }));
    const mod2 = await import('../api/health');
    await expect(mod2.getHealth()).rejects.toThrow('Health check failed: 500');
  });
});
