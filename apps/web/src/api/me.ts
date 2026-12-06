import { apiRequest } from './client';
import type { components } from './schema';

export type MeResponse = components['schemas']['MeResponse'];
export type MeUpdateRequest = components['schemas']['MeUpdateRequest'];
export type ChangePasswordRequest = components['schemas']['ChangePasswordRequest'];
export type SessionListResponse = components['schemas']['SessionListResponse'];
export type SessionItem = components['schemas']['SessionItem'];

export function getMe() {
  return apiRequest<MeResponse>('/api/v1/me');
}

export function updateMe(body: MeUpdateRequest) {
  return apiRequest<MeResponse>('/api/v1/me', { method: 'PATCH', body });
}

export function deleteMe(body: { password: string }) {
  return apiRequest<void>('/api/v1/me', { method: 'DELETE', body });
}

export function changePassword(body: ChangePasswordRequest) {
  return apiRequest<void>('/api/v1/me/password', { method: 'POST', body });
}

export function listSessions() {
  return apiRequest<SessionListResponse>('/api/v1/me/sessions');
}

export function revokeSession(sessionId: string) {
  return apiRequest<void>(`/api/v1/me/sessions/${encodeURIComponent(sessionId)}`, {
    method: 'DELETE',
  });
}
