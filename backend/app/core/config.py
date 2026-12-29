from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    app_name: str = "AI Incident Intelligence"
    app_env: str = "development"
    log_level: str = "INFO"

    database_url: str = (
        "postgresql+asyncpg://incident_ai:incident_ai_secret@localhost:5432/incident_intelligence"
    )

    # LLM Provider: gemini | ollama | mock
    llm_provider: str = "gemini"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-3.5-flash-lite"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1"

    # OpenTelemetry
    otel_exporter_otlp_endpoint: str = "http://localhost:4317"
    otel_service_name: str = "incident-intelligence-backend"

    # GitHub CI/CD Integration
    github_token: str = ""
    github_repo: str = ""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
