import json
from urllib.error import URLError

import pytest

from database.database import Database
from database.models import IPReputation
from intelligence.ip_reputation import IPReputationClient
from backend.services.reputation_service import persist_reputation_result


def test_invalid_ip_is_rejected() -> None:
    client = IPReputationClient(api_key="test-key")

    with pytest.raises(ValueError, match="valid IPv4 or IPv6"):
        client.lookup("not-an-ip")


def test_private_ip_is_not_sent_to_provider() -> None:
    def unexpected_transport(request, timeout):
        raise AssertionError("private IP must not be sent")

    result = IPReputationClient(
        api_key="test-key",
        transport=unexpected_transport,
    ).lookup("192.168.1.10")

    assert result.is_private is True
    assert result.is_public is False
    assert result.lookup_status == "not_applicable"
    assert result.reputation_score is None


def test_public_ip_without_key_returns_not_configured() -> None:
    result = IPReputationClient(api_key="").lookup("8.8.8.8")

    assert result.is_public is True
    assert result.lookup_status == "not_configured"
    assert result.reputation_score is None


def test_successful_lookup_parses_provider_result() -> None:
    def transport(request, timeout):
        assert request.get_header("Key") == "test-key"
        assert "ipAddress=8.8.8.8" in request.full_url
        assert "test-key" not in request.full_url

        body = {
            "data": {
                "abuseConfidenceScore": 83,
                "totalReports": 12,
                "lastReportedAt": "2026-12-28T10:00:00+00:00",
                "countryCode": "US",
                "usageType": "Data Center",
                "isTor": False,
                "isWhitelisted": False,
            }
        }
        return 200, json.dumps(body).encode("utf-8")

    result = IPReputationClient(
        api_key="test-key",
        transport=transport,
    ).lookup("8.8.8.8")

    assert result.lookup_status == "success"
    assert result.reputation_score == 83
    assert result.verdict == "high_reported_abuse"
    assert result.details["total_reports"] == 12


def test_rate_limit_is_returned_as_status() -> None:
    def transport(request, timeout):
        return 429, b""

    result = IPReputationClient(
        api_key="test-key",
        transport=transport,
    ).lookup("8.8.8.8")

    assert result.lookup_status == "rate_limited"
    assert result.reputation_score is None


def test_network_failure_is_returned_as_unavailable() -> None:
    def transport(request, timeout):
        raise URLError("simulated outage")

    result = IPReputationClient(
        api_key="test-key",
        transport=transport,
    ).lookup("8.8.8.8")

    assert result.lookup_status == "unavailable"
    assert result.reputation_score is None


def test_lookup_result_is_persisted() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()
    result = IPReputationClient(api_key="").lookup("8.8.8.8")

    try:
        record_id = persist_reputation_result(database, result)

        with database.session_scope() as session:
            record = session.get(IPReputation, record_id)

        assert record is not None
        assert record.ip_address == "8.8.8.8"
        assert record.lookup_status == "not_configured"
        assert record.reputation_score is None
        assert record.details["is_public"] is True
    finally:
        database.close()