from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

INSECURE_DEFAULT_KEY = "dev-insecure-change-me"
WEAK_ADMIN_PASSWORDS = {"ChangeMe-Admin-123", "admin", "password", "changeme", "Admin-Password-123"}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    environment: str = "development"  # "production" refuses insecure defaults
    database_url: str = "sqlite:///./secureflow.db"
    secret_key: str = INSECURE_DEFAULT_KEY
    base_url: str = "http://localhost:8000"
    cookie_secure: bool = False  # set true behind HTTPS

    max_report_bytes: int = 10_000_000
    access_token_ttl_minutes: int = 480

    # First admin, created at startup when the users table is empty.
    admin_username: str = "admin"
    admin_email: str = "admin@secureflow.local"
    admin_password: str = ""  # empty -> random password printed once in the logs

    # AI advisor. The expert system always runs offline. An optional LOCAL language model (Ollama, no API key, nothing
    # leaves the machine) writes the narrative and translates the plan.
    ai_provider: str = "ollama"  # "ollama" | "none"
    ollama_url: str = "http://localhost:11434"  # in Docker Compose: http://ollama:11434
    ai_model: str = "qwen2.5:3b"  # multilingual (en/fr/es/ar), ~2 GB, runs on CPU
    ai_send_paths: bool = False  # never sends secret locations, regardless

    # Uploaded project archives (scan without CI or GitHub).
    upload_dir: str = "./uploads"
    max_upload_bytes: int = 50_000_000
    max_unpacked_bytes: int = 300_000_000
    max_unpacked_files: int = 30_000

    login_max_attempts: int = 5
    login_window_seconds: int = 300

    @property
    def sqlalchemy_url(self) -> str:
        url = self.database_url
        if url.startswith("postgresql://"):
            url = url.replace("postgresql://", "postgresql+psycopg://", 1)
        if url.startswith("postgres://"):
            url = url.replace("postgres://", "postgresql+psycopg://", 1)
        return url

    def validate_for_runtime(self) -> None:
        if self.environment == "production" and self.secret_key == INSECURE_DEFAULT_KEY:
            raise RuntimeError("SECRET_KEY must be set to a strong random value in production.")
        if self.environment == "production":
            if not self.cookie_secure:
                raise RuntimeError("COOKIE_SECURE must be true in production (serve the dashboard over HTTPS).")
            if self.admin_password in WEAK_ADMIN_PASSWORDS:
                raise RuntimeError("ADMIN_PASSWORD is a documented example value: choose another one (or leave it empty).")
        if len(self.secret_key) < 16:
            raise RuntimeError("SECRET_KEY is too short (minimum 16 characters).")


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
