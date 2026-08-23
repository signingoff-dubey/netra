"""Configuration. Environment-driven, with defaults that run offline.

No secrets live in source. Groq/Gemini keys come from the environment; when they
are absent the AI orchestrator degrades to the local tier plus a deterministic
offline adjudicator, and says so in the audit record.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _load_dotenv() -> None:
    """Minimal .env loader -- avoids a dependency for one feature."""
    path = ROOT / ".env"
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip("'\""))


_load_dotenv()


@dataclass
class AIConfig:
    ollama_host: str = field(default_factory=lambda: os.environ.get("OLLAMA_HOST", "http://localhost:11434"))
    ollama_model: str = field(default_factory=lambda: os.environ.get("OLLAMA_MODEL", "qwen2.5:7b"))
    groq_api_key: str = field(default_factory=lambda: os.environ.get("GROQ_API_KEY", ""))
    groq_model: str = field(default_factory=lambda: os.environ.get("GROQ_MODEL", "llama-3.3-70b-versatile"))
    gemini_api_key: str = field(default_factory=lambda: os.environ.get("GEMINI_API_KEY", ""))
    gemini_model: str = field(default_factory=lambda: os.environ.get("GEMINI_MODEL", "gemini-2.0-flash"))

    # Hard timeouts per tier. A tier that misses its budget is a tier failure,
    # never a verdict.
    local_timeout_s: float = field(default_factory=lambda: _env_float("NETRA_LOCAL_TIMEOUT", 8.0))
    hosted_timeout_s: float = field(default_factory=lambda: _env_float("NETRA_HOSTED_TIMEOUT", 12.0))

    # Escalation thresholds.
    escalate_below_confidence: float = field(
        default_factory=lambda: _env_float("NETRA_ESCALATE_CONFIDENCE", 0.75)
    )
    adjudicate_at_severity: str = field(
        default_factory=lambda: os.environ.get("NETRA_ADJUDICATE_SEVERITY", "high")
    )


@dataclass
class ResponseConfig:
    # Confidence/severity floor for autonomous action (PRD FR13, OQ4).
    auto_action_threshold: float = field(
        default_factory=lambda: _env_float("NETRA_AUTO_ACTION_THRESHOLD", 0.85)
    )
    auto_action_min_severity: str = field(
        default_factory=lambda: os.environ.get("NETRA_AUTO_ACTION_SEVERITY", "high")
    )
    # Simulated response acts on the emulated gateway. Real mode needs raw
    # sockets and root, and is off by default.
    mode: str = field(default_factory=lambda: os.environ.get("NETRA_RESPONSE_MODE", "simulated"))
    kill_latency_budget_s: float = field(
        default_factory=lambda: _env_float("NETRA_KILL_BUDGET", 1.0)
    )


@dataclass
class Config:
    bus: str = field(default_factory=lambda: os.environ.get("NETRA_BUS", "memory"))
    redis_url: str = field(default_factory=lambda: os.environ.get("REDIS_URL", "redis://localhost:6379"))
    db_path: str = field(default_factory=lambda: os.environ.get("NETRA_DB_PATH", str(ROOT / "netra.db")))
    seed: int = field(default_factory=lambda: int(os.environ.get("NETRA_SEED", "1337")))
    host: str = field(default_factory=lambda: os.environ.get("NETRA_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(os.environ.get("NETRA_PORT", "8000")))
    tap_iface: str = field(default_factory=lambda: os.environ.get("NETRA_TAP_IFACE", ""))
    capture_mode: str = field(default_factory=lambda: os.environ.get("NETRA_CAPTURE_MODE", "sim"))
    ai: AIConfig = field(default_factory=AIConfig)
    response: ResponseConfig = field(default_factory=ResponseConfig)

    @property
    def offline(self) -> bool:
        """True when no hosted tier is reachable -- affects escalation only."""
        return not (self.ai.groq_api_key or self.ai.gemini_api_key)


CONFIG = Config()
