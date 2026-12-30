"""Request and response schemas for incident reports."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class IncidentReportCreate(BaseModel):
    """Validated input for generating a report."""

    model_config = ConfigDict(str_strip_whitespace=True)

    title: str = Field(min_length=1, max_length=200)
    period_start: datetime
    period_end: datetime


class IncidentReportRead(BaseModel):
    """Generated report with linked alert IDs."""

    report_id: str
    title: str
    generated_at: datetime
    period_start: datetime
    period_end: datetime
    summary: str
    recommendations: list[str]
    alert_ids: list[str]
    alert_count: int


class IncidentReportPage(BaseModel):
    """Paginated incident report results."""

    items: list[IncidentReportRead]
    total: int
    limit: int
    offset: int