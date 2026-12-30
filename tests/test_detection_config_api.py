from fastapi.testclient import TestClient

from backend.main import create_app


def test_detection_config_defaults_and_update_are_saved() -> None:
    with TestClient(create_app("sqlite:///:memory:")) as client:
        initial = client.get("/api/v1/config/detection")
        updated = client.put(
            "/api/v1/config/detection",
            json={
                "syn_min_attempts": 50,
                "syn_min_rate_per_second": 1.0,
            },
        )
        loaded = client.get("/api/v1/config/detection")

    assert initial.status_code == 200
    assert initial.json()["syn_min_attempts"] == 30

    assert updated.status_code == 200
    assert updated.json()["syn_min_attempts"] == 50

    assert loaded.status_code == 200
    assert loaded.json()["syn_min_attempts"] == 50


def test_invalid_detection_threshold_is_rejected() -> None:
    with TestClient(create_app("sqlite:///:memory:")) as client:
        response = client.put(
            "/api/v1/config/detection",
            json={"port_scan_min_unique_destination_ports": 1},
        )

    assert response.status_code == 422