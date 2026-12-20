"""Environment-driven production configuration for AgentOS."""
from __future__ import annotations

import os
import pathlib
import secrets
from dataclasses import dataclass

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _parse_bool(val: str | None, default: bool = False) -> bool:
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _parse_int(val: str | None, default: int, lo: int, hi: int) -> int:
    try:
        parsed = int(val) if val is not None else default
    except ValueError:
        return default
    return max(lo, min(hi, parsed))


def _parse_float(val: str | None, default: float, lo: float, hi: float) -> float:
    try:
        parsed = float(val) if val is not None else default
    except ValueError:
        return default
    return max(lo, min(hi, parsed))


@dataclass(frozen=True)
class Settings:
    env: str
    host: str
    port: int
    db_path: pathlib.Path
    access_token: str
    token_was_generated: bool
    allowed_hosts: frozenset[str]
    cookie_secure: bool
    session_ttl_seconds: int
    max_workers: int
    worker_timeout_s: float
    step_delay_s: float
    model: str
    log_level: str
    open_browser: bool
    max_body_bytes: int


def load_settings(overrides: dict | None = None) -> Settings:
    env = (os.getenv("AGENTOS_ENV") or "development").strip().lower()
    is_prod = env == "production"

    host = (os.getenv("AGENTOS_HOST") or "127.0.0.1").strip()
    port = _parse_int(os.getenv("AGENTOS_PORT"), 8765, 1, 65535)

    default_db = ROOT / "agentos.db"
    db_path = pathlib.Path(os.getenv("AGENTOS_DB_PATH") or default_db)

    raw_token = (os.getenv("AGENTOS_ACCESS_TOKEN") or "").strip()
    if raw_token:
        if len(raw_token) < 24:
            raise ValueError("AGENTOS_ACCESS_TOKEN must be at least 24 characters long")
        access_token = raw_token
        token_generated = False
    else:
        access_token = secrets.token_urlsafe(32)
        token_generated = True

    raw_hosts = os.getenv("AGENTOS_ALLOWED_HOSTS")
    if raw_hosts:
        allowed_hosts = frozenset(h.strip() for h in raw_hosts.split(",") if h.strip())
    else:
        allowed_hosts = frozenset({f"127.0.0.1:{port}", f"localhost:{port}", f"{host}:{port}"})

    cookie_secure = _parse_bool(os.getenv("AGENTOS_COOKIE_SECURE"), default=is_prod)
    session_ttl = _parse_int(os.getenv("AGENTOS_SESSION_TTL_SECONDS"), 3600 * 8, 60, 86400 * 7)
    max_workers = _parse_int(os.getenv("AGENTOS_MAX_WORKERS"), 3, 1, 8)
    worker_timeout = _parse_float(os.getenv("AGENTOS_WORKER_TIMEOUT_S"), 25.0, 2.0, 120.0)
    step_delay = _parse_float(os.getenv("AGENTOS_DELAY"), 1.4, 0.0, 10.0)
    model = (os.getenv("AGENTOS_MODEL") or "").strip()[:80]
    log_level = (os.getenv("AGENTOS_LOG_LEVEL") or "INFO").strip().upper()
    open_browser = _parse_bool(os.getenv("AGENTOS_OPEN_BROWSER"), default=not is_prod)
    max_body = _parse_int(os.getenv("AGENTOS_MAX_BODY_BYTES"), 16384, 1024, 65536)

    data = dict(
        env=env,
        host=host,
        port=port,
        db_path=db_path,
        access_token=access_token,
        token_was_generated=token_generated,
        allowed_hosts=allowed_hosts,
        cookie_secure=cookie_secure,
        session_ttl_seconds=session_ttl,
        max_workers=max_workers,
        worker_timeout_s=worker_timeout,
        step_delay_s=step_delay,
        model=model,
        log_level=log_level,
        open_browser=open_browser,
        max_body_bytes=max_body,
    )
    if overrides:
        data.update(overrides)
    return Settings(**data)

