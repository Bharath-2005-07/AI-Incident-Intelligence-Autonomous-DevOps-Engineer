import asyncio
import logging
import os
import random
import time

from fastapi import FastAPI, HTTPException
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from prometheus_fastapi_instrumentator import Instrumentator

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("orders-service")

app = FastAPI(title="Orders Service (Monitored Target)", version="1.0.0")

# Chaos state for simulating production incidents
CHAOS_STATE = {
    "error_rate": 0.0,
    "latency_ms": 0,
    "db_down": False,
}

# Prometheus /metrics
Instrumentator(
    should_group_status_codes=False,
    excluded_handlers=["/metrics", "/health"],
).instrument(app).expose(app, endpoint="/metrics", include_in_schema=False)

# OpenTelemetry Tracing
otel_endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://otel-collector:4317")
try:
    resource = Resource.create({"service.name": os.getenv("OTEL_SERVICE_NAME", "orders-service")})
    provider = TracerProvider(resource=resource)
    provider.add_span_processor(
        BatchSpanProcessor(OTLPSpanExporter(endpoint=otel_endpoint, insecure=True))
    )
    trace.set_tracer_provider(provider)
    FastAPIInstrumentor.instrument_app(app)
except Exception as exc:
    logger.warning("OTel init skipped: %s", exc)


@app.get("/health")
async def health() -> dict[str, str]:
    if CHAOS_STATE["db_down"]:
        logger.error("Health check failed: PostgreSQL connection pool exhausted")
        raise HTTPException(status_code=503, detail="Database unavailable")
    return {"status": "healthy", "service": "orders-service"}


@app.get("/orders")
async def list_orders() -> dict:
    if CHAOS_STATE["latency_ms"] > 0:
        await asyncio.sleep(CHAOS_STATE["latency_ms"] / 1000.0)

    if CHAOS_STATE["db_down"]:
        logger.error("psycopg2.OperationalError: FATAL: remaining connection slots are reserved")
        raise HTTPException(status_code=500, detail="Database connection pool exhausted")

    if random.random() < CHAOS_STATE["error_rate"]:
        logger.error("Unhandled NullPointer/KeyError in payment_gateway.charge_card(): missing 'currency'")
        raise HTTPException(status_code=500, detail="Internal payment processing error")

    return {
        "orders": [
            {"id": "ord-101", "amount": 49.99, "status": "completed"},
            {"id": "ord-102", "amount": 129.00, "status": "processing"},
        ],
        "timestamp": time.time(),
    }


@app.post("/chaos/configure")
async def configure_chaos(
    error_rate: float = 0.0,
    latency_ms: int = 0,
    db_down: bool = False,
) -> dict:
    """Inject or clear faults to test AI incident detection and RCA."""
    CHAOS_STATE["error_rate"] = max(0.0, min(1.0, error_rate))
    CHAOS_STATE["latency_ms"] = max(0, latency_ms)
    CHAOS_STATE["db_down"] = db_down
    logger.warning("Chaos state updated: %s", CHAOS_STATE)
    return {"status": "updated", "chaos_state": CHAOS_STATE}
