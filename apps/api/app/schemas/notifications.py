from app.schemas.common import StrictModel


class NotificationResponse(StrictModel):
    id: str
    type: str
    payload: dict[str, object]
    read_at: str | None = None
    created_at: str


class NotificationListResponse(StrictModel):
    items: list[NotificationResponse]
    total: int
    page: int
    page_size: int
    unread_count: int


class NotificationUpdateRequest(StrictModel):
    read: bool


class UnreadCountResponse(StrictModel):
    unread_count: int
