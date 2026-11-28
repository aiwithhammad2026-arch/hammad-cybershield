import { apiRequest } from './client';
import type { components } from './schema';

export type SessionResponse = components['schemas']['SessionResponse'];
export type LoginRequest = components['schemas']['LoginRequest'];
export type LoginResponse = components['schemas']['LoginResponse'];
export type RegisterRequest = components['schemas']['RegisterRequest'];
export type RegisterResponse = components['schemas']['RegisterResponse'];
export type ForgotPasswordRequest = components['schemas']['ForgotPasswordRequest'];
export type ResetPasswordRequest = components['schemas']['ResetPasswordRequest'];
export type UserPublic = components['schemas']['UserPublic'];

export function getSession() {
  return apiRequest<SessionResponse>('/api/v1/auth/session');
}

export function login(body: LoginRequest) {
  return apiRequest<LoginResponse>('/api/v1/auth/login', { method: 'POST', body });
}

export function register(body: RegisterRequest) {
  return apiRequest<RegisterResponse>('/api/v1/auth/register', { method: 'POST', body });
}

export function forgotPassword(body: ForgotPasswordRequest) {
  return apiRequest<void>('/api/v1/auth/forgot-password', { method: 'POST', body });
}

export function resetPassword(body: ResetPasswordRequest) {
  return apiRequest<void>('/api/v1/auth/reset-password', { method: 'POST', body });
}

export function demoEnter() {
  return apiRequest<{ user: UserPublic }>('/api/v1/auth/demo-enter', {
    method: 'POST',
  });
}

export function logout() {
  return apiRequest<void>('/api/v1/auth/logout', { method: 'POST' });
}
