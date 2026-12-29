from fastapi.testclient import TestClient

from backend.main import create_app


def test_health_endpoint_reports_database_connection() -> None:
    with TestClient(create_app("sqlite:///:memory:")) as client:
        response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "database": "connected",
    }


def test_alert_create_search_detail_and_status_update() -> None:
    with TestClient(create_app("sqlite:///:memory:")) as client:
        created_response = client.post(
            "/api/v1/alerts",
            json={
                "source_ip": "192.0.2.10",
                "destination_ip": "198.51.100.20",
                "category": "port_scan_indicator",
                "severity": "medium",
                "risk_score": 48,
                "description": "Multiple destination ports were contacted.",
                "evidence": {"unique_destination_ports": 8},
            },
        )
        assert created_response.status_code == 201
        alert_id = created_response.json()["alert_id"]

        list_response = client.get(
            "/api/v1/alerts",
            params={"severity": "medium", "search": "destination ports"},
        )
        assert list_response.status_code == 200
        assert list_response.json()["total"] == 1

        detail_response = client.get(f"/api/v1/alerts/{alert_id}")
        assert detail_response.status_code == 200
        assert detail_response.json()["alert_id"] == alert_id

        status_response = client.patch(
            f"/api/v1/alerts/{alert_id}/status",
            json={"status": "acknowledged"},
        )
        assert status_response.status_code == 200
        assert status_response.json()["status"] == "acknowledged"
        assert status_response.json()["acknowledged_at"] is not None


def test_invalid_alert_input_returns_422() -> None:
    with TestClient(create_app("sqlite:///:memory:")) as client:
        response = client.post(
            "/api/v1/alerts",
            json={
                "source_ip": "not-an-ip",
                "category": "test",
                "severity": "high",
                "risk_score": 101,
                "description": "Invalid test input.",
            },
        )

    assert response.status_code == 422


def test_missing_alert_returns_404() -> None:
    with TestClient(create_app("sqlite:///:memory:")) as client:
        response = client.get("/api/v1/alerts/does-not-exist")

    assert response.status_code == 404