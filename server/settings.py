#!/usr/bin/env python3
"""Wolf Hunter platform — runtime settings (env-configurable)."""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _load_dotenv():
    """Load KEY=VALUE pairs from the project .env (existing env vars win)."""
    path = PROJECT_ROOT / ".env"
    if not path.exists():
        return
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
            value = value[1:-1]
        if key:
            os.environ.setdefault(key, value)


_load_dotenv()


def _env(name, default=None):
    value = os.environ.get(name)
    return value if value not in (None, "") else default


def _env_int(name, default):
    try:
        return int(_env(name, default))
    except (TypeError, ValueError):
        return default


def _env_float(name, default):
    try:
        return float(_env(name, default))
    except (TypeError, ValueError):
        return default


def _env_list(name, default=None):
    raw = _env(name)
    if raw is None:
        return list(default or [])
    return [x.strip() for x in raw.split(",") if x.strip()]


DEFAULT_MODELS = {
    "anthropic": "claude-sonnet-4-20250514",
    "openai": "gpt-4o-mini",
    "ollama": "llama3.1",
}

DEFAULT_BASE_URLS = {
    "anthropic": "https://api.anthropic.com",
    "openai": "https://api.openai.com/v1",
    "ollama": "http://127.0.0.1:11434/v1",
}

DEFAULT_BLOCKED_SHELL_PATTERNS = [
    "rm -rf /",
    "rm -rf --no-preserve-root",
    "mkfs",
    "shutdown",
    "reboot",
    "diskpart",
    "del /f /s /q c:\\",
    "format c:",
    "bcdedit",
]


@dataclass
class Settings:
    """Server-wide settings loaded from WH_* / *_API_KEY environment variables."""

    db_path: str = field(default_factory=lambda: _env(
        "WH_DB_PATH", str(PROJECT_ROOT / "server_data" / "wolfhunter.db")))
    host: str = field(default_factory=lambda: _env("WH_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: _env_int("WH_PORT", 8787))

    llm_provider: str = field(default_factory=lambda: _env("WH_LLM_PROVIDER", ""))
    llm_model: str = field(default_factory=lambda: _env("WH_LLM_MODEL", ""))
    llm_api_key: str = field(default_factory=lambda: _env("WH_LLM_API_KEY", ""))
    llm_base_url: str = field(default_factory=lambda: _env("WH_LLM_BASE_URL", ""))

    max_workers_default: int = field(default_factory=lambda: _env_int("WH_MAX_WORKERS", 2))
    request_timeout: int = field(default_factory=lambda: _env_int("WH_REQUEST_TIMEOUT", 20))
    llm_timeout: int = field(default_factory=lambda: _env_int("WH_LLM_TIMEOUT", 60))
    rate_limit_rps: float = field(default_factory=lambda: _env_float("WH_RATE_LIMIT_RPS", 5.0))
    budget_tokens_default: int = field(default_factory=lambda: _env_int("WH_BUDGET_TOKENS", 0))
    budget_turns_default: int = field(default_factory=lambda: _env_int("WH_BUDGET_TURNS", 0))
    max_worker_turns: int = field(default_factory=lambda: _env_int("WH_MAX_WORKER_TURNS", 10))
    max_intents_per_round: int = field(default_factory=lambda: _env_int("WH_MAX_INTENTS_PER_ROUND", 4))

    blocked_shell_patterns: List[str] = field(
        default_factory=lambda: _env_list("WH_BLOCKED_SHELL_PATTERNS", DEFAULT_BLOCKED_SHELL_PATTERNS))

    def resolve_llm(self):
        """Resolve provider/model/key/base_url with sensible env fallbacks."""
        provider = (self.llm_provider or "").strip().lower()
        if not provider:
            if _env("ANTHROPIC_API_KEY"):
                provider = "anthropic"
            elif _env("OPENAI_API_KEY"):
                provider = "openai"
            else:
                provider = "ollama"
        key = self.llm_api_key
        if not key:
            if provider == "anthropic":
                key = _env("ANTHROPIC_API_KEY", "")
            elif provider == "openai":
                key = _env("OPENAI_API_KEY", "")
        model = self.llm_model or DEFAULT_MODELS.get(provider, "llama3.1")
        base_url = (self.llm_base_url or DEFAULT_BASE_URLS.get(provider, "")).rstrip("/")
        return {
            "provider": provider,
            "model": model,
            "api_key": key or "",
            "base_url": base_url,
            "configured": bool(key) or provider == "ollama",
        }
