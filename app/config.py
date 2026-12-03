import os
from dataclasses import dataclass
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


@dataclass(frozen=True)
class Settings:
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "").strip()
    GITHUB_TOKEN: str = os.getenv("GITHUB_TOKEN", "").strip()
    CHAT_MODELS: tuple[str, ...] = ("gemini-3.5-flash-lite", "gemini-3.8-flash")
    EMBED_MODEL: str = "gemini-embedding-001"
    DATA_DIR: Path = BASE_DIR / "data"
    SQLITE_DB_PATH: Path = BASE_DIR / "data" / "pr_sentinel.db"
    CHROMA_DIR: Path = BASE_DIR / "data" / "chroma_db"
    MAX_REVISIONS: int = 2
    MAX_DIFF_CHARS: int = 18000

    def ensure_dirs(self) -> None:
        self.DATA_DIR.mkdir(parents=True, exist_ok=True)
        self.CHROMA_DIR.mkdir(parents=True, exist_ok=True)


settings = Settings()
settings.ensure_dirs()