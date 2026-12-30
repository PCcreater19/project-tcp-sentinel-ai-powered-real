from contextlib import asynccontextmanager
from collections.abc import AsyncIterator

from fastapi import FastAPI

from backend.api.alerts import router as alerts_router
from backend.api.health import router as health_router
from backend.api.traffic import router as traffic_router
from backend.api.ml import router as ml_router
from database.database import Database

from pathlib import Path

from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

import logging

from ml_engine.anomaly_detector import AnomalyDetector
from backend.api.intelligence import router as intelligence_router

from backend.api.reports import router as reports_router
from backend.api.threats import router as threats_router
from backend.api.config import router as config_router
def create_app(
    database_url: str | None = None,
    model_path: str | Path | None = None,
) -> FastAPI:
    """Build the API app and manage its database lifetime."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        database = Database(database_url)
        database.create_schema()
        project_root = Path(__file__).resolve().parents[1]
        saved_model = (
            Path(model_path)
            if model_path is not None
            else project_root / "models" / "isolation_forest.joblib"
        )

        app.state.anomaly_detector = None
        if saved_model.exists():
            try:
                app.state.anomaly_detector = AnomalyDetector.load(saved_model)
            except Exception:
                logging.exception("Could not load the saved anomaly model")
        app.state.database = database

        try:
            yield
        finally:
            database.close()

    app = FastAPI(
        title="TCP Sentinel API",
        version="0.1.0",
        description="Defensive TCP traffic monitoring and alert management API.",
        lifespan=lifespan,
    )
    app.include_router(health_router)
    app.include_router(traffic_router)
    app.include_router(alerts_router)
    app.include_router(ml_router)
    app.include_router(intelligence_router)
    app.include_router(reports_router)
    app.include_router(threats_router)
    app.include_router(config_router)
    dashboard_dir = Path(__file__).resolve().parents[1] / "dashboard"
    app.mount(
        "/static",
        StaticFiles(directory=str(dashboard_dir)),
        name="dashboard-static",
    )

    @app.get("/", include_in_schema=False)
    def dashboard_home() -> FileResponse:
        return FileResponse(dashboard_dir / "index.html")
    return app


app = create_app()