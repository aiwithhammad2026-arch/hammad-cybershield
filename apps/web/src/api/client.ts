import { IS_MOCK } from './env';
import { mockApi } from './mock/mock-api';

type RequestOptions = {
  method?: string;
  body?: unknown;
};

async function realRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const response = await fetch(path, {
    method: options.method ?? 'GET',
    headers: options.body ? { 'Content-Type': 'application/json' } : undefined,
    body: options.body ? JSON.stringify(options.body) : undefined,
    credentials: 'include',
  });
  if (!response.ok) {
    throw new Error(`Request failed: ${response.status}`);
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
