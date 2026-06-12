from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    openrouter_api_key: str = ""
    openrouter_model: str = "openrouter/free"
    capture_interface: str = ""
    anomaly_threshold: float = 0.65
    window_seconds: int = 5
    database_path: str = str(BASE_DIR / "data" / "cyberbrain.db")
    chroma_path: str = str(BASE_DIR / "data" / "chroma")
    model_path: str = str(BASE_DIR / "data" / "models")
    replay_path: str = str(BASE_DIR / "data" / "replay")
    rag_top_k: int = 5
    llm_max_tokens: int = 1024
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


settings = Settings()
