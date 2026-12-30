"""AbuseIPDB lookup with safe unavailable and not-configured results."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from dotenv import load_dotenv


load_dotenv()

PROVIDER = "abuseipdb"
ENDPOINT = "https://api.abuseipdb.com/api/v2/check"


@dataclass(frozen=True, slots=True)
class IPReputationResult:
    """Reputation lookup result and its availability status."""

    ip_address: str
    is_private: bool
    is_public: bool
    provider: str
    lookup_status: str
    reputation_score: int | None
    verdict: str | None
    checked_at: datetime
    details: dict[str, object]


class Transport(Protocol):
    """Injectable HTTP transport interface for testing."""

    def __call__(
        self,
        request: Request,
        timeout: float,
    ) -> tuple[int, bytes]:
        """Return the HTTP status and response body."""


def _default_transport(request: Request, timeout: float) -> tuple[int, bytes]:
    """Perform one HTTPS request using the Python standard library."""
    with urlopen(request, timeout=timeout) as response:
        return response.status, response.read()


class IPReputationClient:
    """Look up public IP reputation without failing when the provider is down."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        max_age_days: int | None = None,
        timeout_seconds: float = 5.0,
        transport: Transport | None = None,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be greater than zero")

        configured_age = max_age_days
        if configured_age is None:
            configured_age = int(os.getenv("ABUSEIPDB_MAX_AGE_DAYS", "90"))

        if not 1 <= configured_age <= 365:
            raise ValueError("max_age_days must be between 1 and 365")

        configured_key = (
            api_key
            if api_key is not None
            else os.getenv("ABUSEIPDB_API_KEY", "")
        )

        self.api_key = configured_key.strip()
        self.max_age_days = configured_age
        self.timeout_seconds = timeout_seconds
        self._transport = transport or _default_transport

    def lookup(self, value: str) -> IPReputationResult:
        """Check one IP; skip non-public addresses and handle outages safely."""
        try:
            address = ip_address(value)
        except ValueError as error:
            raise ValueError("value must be a valid IPv4 or IPv6 address") from error

        normalized_ip = str(address)
        checked_at = datetime.now(timezone.utc)
        is_public = address.is_global

        if not is_public:
            return IPReputationResult(
                ip_address=normalized_ip,
                is_private=address.is_private,
                is_public=False,
                provider=PROVIDER,
                lookup_status="not_applicable",
                reputation_score=None,
                verdict=None,
                checked_at=checked_at,
                details={"reason": "non_public_address"},
            )

        if not self.api_key:
            return IPReputationResult(
                ip_address=normalized_ip,
                is_private=address.is_private,
                is_public=True,
                provider=PROVIDER,
                lookup_status="not_configured",
                reputation_score=None,
                verdict=None,
                checked_at=checked_at,
                details={},
            )

        query = urlencode(
            {
                "ipAddress": normalized_ip,
                "maxAgeInDays": self.max_age_days,
            }
        )
        request = Request(
            f"{ENDPOINT}?{query}",
            headers={
                "Key": self.api_key,
                "Accept": "application/json",
            },
            method="GET",
        )

        try:
            status_code, body = self._transport(
                request,
                self.timeout_seconds,
            )
        except HTTPError as error:
            return self._failure(
                normalized_ip,
                address.is_private,
                checked_at,
                self._http_status(error.code),
                {"http_status": error.code},
            )
        except (URLError, TimeoutError, OSError) as error:
            return self._failure(
                normalized_ip,
                address.is_private,
                checked_at,
                "unavailable",
                {"error_type": type(error).__name__},
            )

        if status_code != 200:
            return self._failure(
                normalized_ip,
                address.is_private,
                checked_at,
                self._http_status(status_code),
                {"http_status": status_code},
            )

        try:
            payload = json.loads(body)
            data = payload["data"]
            score = data["abuseConfidenceScore"]
        except (json.JSONDecodeError, KeyError, TypeError):
            return self._failure(
                normalized_ip,
                address.is_private,
                checked_at,
                "invalid_response",
                {},
            )

        if (
            isinstance(score, bool)
            or not isinstance(score, int)
            or not 0 <= score <= 100
        ):
            return self._failure(
                normalized_ip,
                address.is_private,
                checked_at,
                "invalid_response",
                {},
            )

        if score >= 75:
            verdict = "high_reported_abuse"
        elif score >= 25:
            verdict = "reported_activity"
        else:
            verdict = "no_or_low_reported_activity"

        details = {
            "total_reports": data.get("totalReports"),
            "last_reported_at": data.get("lastReportedAt"),
            "country_code": data.get("countryCode"),
            "usage_type": data.get("usageType"),
            "is_tor": data.get("isTor"),
            "is_whitelisted": data.get("isWhitelisted"),
        }

        return IPReputationResult(
            ip_address=normalized_ip,
            is_private=address.is_private,
            is_public=True,
            provider=PROVIDER,
            lookup_status="success",
            reputation_score=score,
            verdict=verdict,
            checked_at=checked_at,
            details=details,
        )

    @staticmethod
    def _http_status(status_code: int) -> str:
        """Map provider HTTP failures to safe application statuses."""
        if status_code == 429:
            return "rate_limited"
        if status_code in (401, 403):
            return "unauthorized"
        return "provider_error"

    @staticmethod
    def _failure(
        normalized_ip: str,
        is_private: bool,
        checked_at: datetime,
        status: str,
        details: dict[str, object],
    ) -> IPReputationResult:
        """Create a result for a failed lookup without exposing secrets."""
        return IPReputationResult(
            ip_address=normalized_ip,
            is_private=is_private,
            is_public=not is_private,
            provider=PROVIDER,
            lookup_status=status,
            reputation_score=None,
            verdict=None,
            checked_at=checked_at,
            details=details,
        )