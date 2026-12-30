from fastapi.testclient import TestClient

from backend.main import create_app


def test_dashboard_and_assets_are_served() -> None:
    with TestClient(create_app("sqlite:///:memory:")) as client:
        page = client.get("/")
        css = client.get("/static/styles.css")
        javascript = client.get("/static/app.js")
    threats_page = client.get("/static/threats.html")
    threats_css = client.get("/static/threats.css")
    threats_js = client.get("/static/threats.js")

    assert threats_page.status_code == 200
    assert threats_css.status_code == 200
    assert threats_js.status_code == 200

    assert page.status_code == 200
    assert "TCP SENTINEL" in page.text
    assert css.status_code == 200
    assert "metric-grid" in css.text
    assert javascript.status_code == 200
    assert "/api/v1/traffic/summary" in javascript.text
    assert 'id="anomalyRows"' in page.text
    assert "/api/v1/ml/anomalies" in javascript.text