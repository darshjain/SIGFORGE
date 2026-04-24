from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parent.parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SIGFORGE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    ollama_host: str = "http://localhost:11434"
    ollama_model: str = "gemma3:1b"
    ollama_request_timeout: float = 180.0

    db_path: Path = ROOT / "data" / "sigforge.duckdb"
    log_level: str = "INFO"

    attack_data_path: Path = ROOT / "data" / "attack" / "enterprise.json"
    corpus_path: Path = ROOT / "data" / "corpus" / "events.yaml"

    max_reflection_iterations: int = 3
    reflection_improvement_threshold: float = 0.02

    generation_max_tokens: int = 4096
    generation_temperature: float = 0.0


settings = Settings()
