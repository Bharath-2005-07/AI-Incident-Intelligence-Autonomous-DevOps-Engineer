import logging

from fastapi import FastAPI
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from prometheus_fastapi_instrumentator import Instrumentator

from app.core.config import settings

logger = logging.getLogger(__name__)


def setup_telemetry(app: FastAPI, service_name: str | None = None) -> None:
    """Configure OpenTelemetry tracing and Prometheus metrics for FastAPI."""
    svc = service_name or settings.otel_service_name

    # Prometheus /metrics endpoint
    Instrumentator(
        should_group_status_codes=False,
        excluded_handlers=["/metrics", "/health/live", "/health/ready"],
    ).instrument(app).expose(app, endpoint="/metrics", include_in_schema=False)

    # OpenTelemetry tracing
    try:
        resource = Resource.create({"service.name": svc})
        provider = TracerProvider(resource=resource)
        exporter = OTLPSpanExporter(
            endpoint=settings.otel_exporter_otlp_endpoint,
            insecure=True,
        )
        provider.add_span_processor(BatchSpanProcessor(exporter))
        trace.set_tracer_provider(provider)
        FastAPIInstrumentor.instrument_app(app)
        logger.info("OpenTelemetry initialized for %s -> %s", svc, settings.otel_exporter_otlp_endpoint)
    except Exception as exc:  # pragma: no cover - non-fatal if collector is absent
        logger.warning("OpenTelemetry setup skipped: %s", exc)
