from app.schemas.common import StrictModel


class NotificationResponse(StrictModel):
    id: str
    type: str
    payload: dict[str, object]
    read_at: str | None = None
    created_at: str


class NotificationListResponse(StrictModel):
    items: list[NotificationResponse]
    unread_count: int


class NotificationUpdateRequest(StrictModel):
    read: bool
