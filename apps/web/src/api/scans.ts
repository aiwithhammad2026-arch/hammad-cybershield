import { apiRequest } from './client';
import type { components } from './schema';

export type ScanResponse = components['schemas']['ScanResponse'];
export type ScanDetailResponse = components['schemas']['ScanDetailResponse'];
export type ScanListResponse = components['schemas']['ScanListResponse'];
export type ScanCreateRequest = components['schemas']['ScanCreateRequest'];

export type ScanListParams = {
  page?: number;
  page_size?: number;
  sort?: string;
  project_id?: string;
  status?: string;
};

export function listScans(params: ScanListParams = {}) {
  const search = new URLSearchParams();
  if (params.page != null) search.set('page', String(params.page));
  if (params.page_size != null) search.set('page_size', String(params.page_size));
  if (params.sort) search.set('sort', params.sort);
  if (params.project_id) search.set('project_id', params.project_id);
  if (params.status) search.set('status', params.status);
  const qs = search.toString();
  return apiRequest<ScanListResponse>(`/api/v1/scans${qs ? `?${qs}` : ''}`);
}

export function getScan(scanId: string) {
  return apiRequest<ScanDetailResponse>(`/api/v1/scans/${encodeURIComponent(scanId)}`);
}

export function createScan(body: ScanCreateRequest) {
  return apiRequest<ScanResponse>('/api/v1/scans', { method: 'POST', body });
}

export function cancelScan(scanId: string) {
  return apiRequest<ScanResponse>(`/api/v1/scans/${encodeURIComponent(scanId)}/cancel`, { method: 'POST' });
}
