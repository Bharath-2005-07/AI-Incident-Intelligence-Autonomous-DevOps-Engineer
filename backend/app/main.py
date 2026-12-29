from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import approvals, context, health, incidents, webhooks
from app.core.config import settings
from app.core.database import Base, engine
from app.core.telemetry import setup_telemetry
import app.models  # noqa: F401 - ensure all ORM models are registered


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize database tables on startup in development."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    await engine.dispose()


app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="AI Incident Intelligence & Autonomous DevOps Engineer",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

setup_telemetry(app)

app.include_router(health.router)
app.include_router(incidents.router)
app.include_router(webhooks.router)
app.include_router(context.router)
app.include_router(approvals.router)
