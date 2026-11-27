import { apiRequest } from './client';
import type { components } from './schema';

export type SessionResponse = components['schemas']['SessionResponse'];

export function getSession() {
  return apiRequest<SessionResponse>('/api/v1/auth/session');
}

export function demoEnter() {
  return apiRequest<{ user: components['schemas']['UserPublic'] }>('/api/v1/auth/demo-enter', {
    method: 'POST',
  });
}

export function logout() {
  return apiRequest<void>('/api/v1/auth/logout', { method: 'POST' });
}
