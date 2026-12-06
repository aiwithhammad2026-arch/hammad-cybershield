import { apiRequest } from './client';
import type { components } from './schema';

export type ReportResponse = components['schemas']['ReportResponse'];
export type ReportListResponse = components['schemas']['ReportListResponse'];
export type ReportCreateRequest = components['schemas']['ReportCreateRequest'];

export type ReportListParams = {
  page?: number;
  page_size?: number;
  scan_id?: string;
};

export function listReports(params: ReportListParams = {}) {
  const search = new URLSearchParams();
  if (params.page != null) search.set('page', String(params.page));
  if (params.page_size != null) search.set('page_size', String(params.page_size));
  if (params.scan_id) search.set('scan_id', params.scan_id);
  const qs = search.toString();
  return apiRequest<ReportListResponse>(`/api/v1/reports${qs ? `?${qs}` : ''}`);
}

export function createReport(body: ReportCreateRequest) {
  return apiRequest<ReportResponse>('/api/v1/reports', { method: 'POST', body });
}

export function deleteReport(reportId: string) {
  return apiRequest<void>(`/api/v1/reports/${encodeURIComponent(reportId)}`, { method: 'DELETE' });
}

export function reportDownloadUrl(reportId: string): string {
  return `/api/v1/reports/${encodeURIComponent(reportId)}/download`;
}
