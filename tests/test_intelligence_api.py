from datetime import datetime, timezone

from fastapi.testclient import TestClient

from backend.main import create_app
from intelligence.ip_reputation import IPReputationResult


class FakeIPReputationClient:
    """Return deterministic data without contacting an external provider."""

    def lookup(self, address: str) -> IPReputationResult:
        return IPReputationResult(
            ip_address=address,
            is_private=False,
            is_public=True,
            provider="abuseipdb",
            lookup_status="success",
            reputation_score=42,
            verdict="reported_activity",
            checked_at=datetime.now(timezone.utc),
            details={"total_reports": 3},
        )


def test_lookup_saves_result_and_history_returns_it(
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        "backend.api.intelligence.IPReputationClient",
        FakeIPReputationClient,
    )

    with TestClient(create_app("sqlite:///:memory:")) as client:
        lookup = client.post(
            "/api/v1/intelligence/ip/8.8.8.8/lookup"
        )
        history = client.get(
            "/api/v1/intelligence/ip/8.8.8.8/history"
        )

    assert lookup.status_code == 200
    assert lookup.json()["lookup_status"] == "success"
    assert lookup.json()["reputation_score"] == 42

    assert history.status_code == 200
    assert history.json()["total"] == 1
    assert history.json()["items"][0]["ip_address"] == "8.8.8.8"


def test_invalid_ip_is_rejected() -> None:
    with TestClient(create_app("sqlite:///:memory:")) as client:
        response = client.post(
            "/api/v1/intelligence/ip/not-an-ip/lookup"
        )

    assert response.status_code == 422