from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.models.enums import AuditActorType


class AuditLogResponse(BaseModel):
    """Immutable audit trail record."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    actor_type: AuditActorType
    actor_id: str | None
    action: str
    entity_type: str
    entity_id: uuid.UUID | None
    details: dict[str, Any] | None
    ip_address: str | None
    created_at: datetime
