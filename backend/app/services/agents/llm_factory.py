import logging

from langchain_core.language_models.chat_models import BaseChatModel

from app.core.config import settings

logger = logging.getLogger(__name__)


def get_chat_model() -> BaseChatModel | None:
    """Return configured LangChain chat model (Gemini or Ollama), or None for offline heuristic mode."""
    provider = settings.llm_provider.lower().strip()

    if provider == "gemini":
        key = settings.gemini_api_key.strip()
        if not key or key == "your_gemini_api_key_here":
            logger.info("GEMINI_API_KEY not set; using deterministic offline RCA engine.")
            return None
        from langchain_google_genai import ChatGoogleGenerativeAI

        return ChatGoogleGenerativeAI(
            model=settings.gemini_model,
            google_api_key=key,
            temperature=0.1,
        )

    if provider == "ollama":
        from langchain_ollama import ChatOllama

        return ChatOllama(
            model=settings.ollama_model,
            base_url=settings.ollama_base_url,
            temperature=0.1,
        )

    return None
