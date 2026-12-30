"""Response schemas for IP reputation and threat intelligence."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class IPReputationLookupResponse(BaseModel):
    """Result from a single requested IP reputation lookup."""

    ip_address: str
    is_private: bool
    is_public: bool
    provider: str
    lookup_status: str
    reputation_score: int | None
    verdict: str | None
    checked_at: datetime
    details: dict[str, Any]


class IPReputationRecordRead(BaseModel):
    """Stored reputation history record."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    ip_address: str
    is_private: bool
    provider: str
    lookup_status: str
    reputation_score: int | None
    verdict: str | None
    checked_at: datetime
    details: dict[str, Any]


class IPReputationHistoryResponse(BaseModel):
    """Paginated stored reputation results for one IP."""

    ip_address: str
    total: int
    limit: int
    offset: int
    items: list[IPReputationRecordRead]