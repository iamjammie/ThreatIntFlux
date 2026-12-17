import logging

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.config import get_settings
from app.database import engine
from app.ratelimit import rate_limit
from app.routers import admin, alerts, analytics, auth, feeds, indicators, investigations

settings = get_settings()
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

production = settings.environment == "production"
app = FastAPI(
    title="ThreatIntFlux API", version="1.0.0",
    docs_url=None if production else "/api/docs", redoc_url=None,
    openapi_url=None if production else "/api/openapi.json",
)

app.add_middleware(
    CORSMiddleware, allow_origins=settings.cors_origin_list, allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cache-Control", "no-store")
    if request.url.path.startswith("/api/v1"):
        response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    return response


API = "/api/v1"
global_limit = [Depends(rate_limit("api", "rate_limit_per_minute"))]
for module in (auth, indicators, feeds, alerts, investigations, analytics, admin):
    app.include_router(module.router, prefix=API, dependencies=global_limit)


@app.get("/api/health", tags=["health"])
def health() -> dict:
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))
    return {"status": "ok"}
