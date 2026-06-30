from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from app.core.config import get_settings
from app.core.database import engine, Base
from app.middleware.rate_limit import limiter
from app.api.auth import router as auth_router
from app.api.urls import router as urls_router
from app.api.emails import router as emails_router
from app.api.reports import router as reports_router
from app.api.dashboard import router as dashboard_router

import app.models.user
import app.models.activity_log

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.APP_NAME,
        version="1.0.0",
        description="AI-powered phishing detection platform with URL scanning, email analysis, and threat intelligence.",
        lifespan=lifespan,
    )

    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(auth_router)
    app.include_router(urls_router)
    app.include_router(emails_router)
    app.include_router(reports_router)
    app.include_router(dashboard_router)

    @app.get("/api/health")
    @limiter.limit("30/minute")
    async def health_check(request=None):
        return {"status": "healthy", "service": settings.APP_NAME}

    return app


app = create_app()
