import { apiRequest } from './client';
import type { components } from './schema';

export type ProjectResponse = components['schemas']['ProjectResponse'];
export type ProjectListResponse = components['schemas']['ProjectListResponse'];
export type ProjectDetailResponse = components['schemas']['ProjectDetailResponse'];
export type ProjectCreateRequest = components['schemas']['ProjectCreateRequest'];
export type ProjectUpdateRequest = components['schemas']['ProjectUpdateRequest'];
export type ProjectVerifyRequest = components['schemas']['ProjectVerifyRequest'];
export type ProjectVerifyResponse = components['schemas']['ProjectVerifyResponse'];

export type ProjectListParams = {
  page?: number;
  page_size?: number;
  sort?: string;
  q?: string;
  verified?: boolean;
};

export function listProjects(params: ProjectListParams = {}) {
  const search = new URLSearchParams();
  if (params.page != null) search.set('page', String(params.page));
  if (params.page_size != null) search.set('page_size', String(params.page_size));
  if (params.sort) search.set('sort', params.sort);
  if (params.q) search.set('q', params.q);
  if (params.verified !== undefined) search.set('verified', String(params.verified));
  const qs = search.toString();
  return apiRequest<ProjectListResponse>(`/api/v1/projects${qs ? `?${qs}` : ''}`);
}

export function createProject(body: ProjectCreateRequest) {
  return apiRequest<ProjectResponse>('/api/v1/projects', { method: 'POST', body });
}

export function getProject(projectId: string) {
  return apiRequest<ProjectDetailResponse>(`/api/v1/projects/${encodeURIComponent(projectId)}`);
}

export function updateProject(projectId: string, body: ProjectUpdateRequest) {
  return apiRequest<ProjectResponse>(`/api/v1/projects/${encodeURIComponent(projectId)}`, {
    method: 'PATCH',
    body,
  });
}

export function deleteProject(projectId: string) {
  return apiRequest<void>(`/api/v1/projects/${encodeURIComponent(projectId)}`, {
    method: 'DELETE',
  });
}

export function verifyProject(projectId: string, body: ProjectVerifyRequest) {
  return apiRequest<ProjectVerifyResponse>(
    `/api/v1/projects/${encodeURIComponent(projectId)}/verify`,
    { method: 'POST', body },
  );
}
