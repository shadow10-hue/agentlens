"""Configuration centrale d'AgentLens (variables d'environnement, valeurs par défaut sûres)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _bool(name: str, default: bool) -> bool:
    v = os.getenv(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    # Stockage local des traces / résultats
    db_path: Path = field(default_factory=lambda: Path(os.getenv("AGENTLENS_DB", ROOT / "data" / "agentlens.db")))
    # LLM (API compatible OpenAI : Ollama, LM Studio, vLLM, OpenAI...)
    llm_base_url: str = field(default_factory=lambda: os.getenv("AGENTLENS_LLM_BASE_URL", "http://localhost:11434/v1"))
    llm_model: str = field(default_factory=lambda: os.getenv("AGENTLENS_LLM_MODEL", "qwen2.5-coder-8k"))
    llm_api_key: str = field(default_factory=lambda: os.getenv("AGENTLENS_LLM_API_KEY", "ollama"))
    judge_model: str = field(default_factory=lambda: os.getenv("AGENTLENS_JUDGE_MODEL", os.getenv("AGENTLENS_LLM_MODEL", "qwen2.5-coder-8k")))
    # Capture du contenu des prompts dans les traces (opt-in recommandé par les conventions GenAI)
    capture_content: bool = field(default_factory=lambda: _bool("AGENTLENS_CAPTURE_CONTENT", True))
    # Masquage des secrets / PII dans le contenu capturé
    redact: bool = field(default_factory=lambda: _bool("AGENTLENS_REDACT", True))
    # Export OTLP additionnel (Phoenix, Langfuse, Jaeger, collecteur AgentLens distant...)
    otlp_endpoint: str | None = field(default_factory=lambda: os.getenv("AGENTLENS_OTLP_ENDPOINT"))
    otlp_token: str | None = field(default_factory=lambda: os.getenv("AGENTLENS_OTLP_TOKEN"))
    # Collecteur
    collector_host: str = field(default_factory=lambda: os.getenv("AGENTLENS_HOST", "127.0.0.1"))
    collector_port: int = field(default_factory=lambda: int(os.getenv("AGENTLENS_PORT", "4318")))
    ingest_token: str | None = field(default_factory=lambda: os.getenv("AGENTLENS_INGEST_TOKEN"))
    max_ingest_bytes: int = 5 * 1024 * 1024


settings = Settings()
