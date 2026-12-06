import { apiRequest } from './client';
import type { components } from './schema';

export type NotificationResponse = components['schemas']['NotificationResponse'];
export type NotificationListResponse = components['schemas']['NotificationListResponse'];
export type UnreadCountResponse = components['schemas']['UnreadCountResponse'];
export type NotificationUpdateRequest = components['schemas']['NotificationUpdateRequest'];

export type NotificationListParams = {
  page?: number;
  page_size?: number;
  unread_only?: boolean;
};

export function listNotifications(params: NotificationListParams = {}) {
  const search = new URLSearchParams();
  if (params.page != null) search.set('page', String(params.page));
  if (params.page_size != null) search.set('page_size', String(params.page_size));
  if (params.unread_only != null) search.set('unread_only', String(params.unread_only));
  const qs = search.toString();
  return apiRequest<NotificationListResponse>(`/api/v1/notifications${qs ? `?${qs}` : ''}`);
}

export function getUnreadCount() {
  return apiRequest<UnreadCountResponse>('/api/v1/notifications/unread-count');
}

export function markNotificationRead(notificationId: string, body: NotificationUpdateRequest) {
  return apiRequest<NotificationResponse>(
    `/api/v1/notifications/${encodeURIComponent(notificationId)}/read`,
    { method: 'PATCH', body },
  );
}

export function markAllNotificationsRead() {
  return apiRequest<void>('/api/v1/notifications/read-all', { method: 'POST' });
}
