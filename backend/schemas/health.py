from typing import Literal

from pydantic import BaseModel


class HealthResponse(BaseModel):
    """API and database health status."""

    status: Literal["ok"]
    database: Literal["connected"]