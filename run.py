"""AgentOS production launcher: loads env settings, manages graceful shutdown, starts Uvicorn."""
from __future__ import annotations

import pathlib
import signal
import sys
import threading
import time
import webbrowser

ROOT = pathlib.Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import uvicorn

from agentos.config import load_settings
from agentos.engine import Runtime
from agentos.logging_utils import get_logger
from agentos.server import create_app


def main() -> None:
    cfg = load_settings()
    logger = get_logger("agentos", level=cfg.log_level)

    rt = Runtime(
        cfg.db_path,
        delay=cfg.step_delay_s,
        model=cfg.model,
        max_workers=cfg.max_workers,
        worker_timeout_s=cfg.worker_timeout_s,
        access_token=cfg.access_token,
        session_ttl_seconds=cfg.session_ttl_seconds,
    )
    stop_event = threading.Event()

    def handle_signal(signum, _frame) -> None:
        logger.info("shutdown_signal_received", extra={"fields": {"signal": signum}})
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, handle_signal)
        except (OSError, ValueError):
            pass

    def scheduler_loop() -> None:
        while not stop_event.is_set():
            try:
                rt.tick()
            except Exception:
                logger.exception("scheduler_tick_error")
            stop_event.wait(0.25)

    worker_thread = threading.Thread(target=scheduler_loop, name="agentos-scheduler", daemon=True)
    worker_thread.start()

    app = create_app(
        rt,
        allowed_hosts=cfg.allowed_hosts,
        require_auth=True,
        cookie_secure=cfg.cookie_secure,
        max_body_bytes=cfg.max_body_bytes,
        log_level=cfg.log_level,
    )

    display_host = "127.0.0.1" if cfg.host == "0.0.0.0" else cfg.host
    base_url = f"http://{display_host}:{cfg.port}"
    logger.info(
        "agentos_started",
        extra={
            "fields": {
                "env": cfg.env,
                "url": base_url,
                "db": str(cfg.db_path),
                "max_workers": cfg.max_workers,
                "cookie_secure": cfg.cookie_secure,
            }
        },
    )

    if cfg.token_was_generated:
        print(f"Access token (ephemeral): {cfg.access_token}", flush=True)
        print(f"Console login URL:        {base_url}/", flush=True)
        print(f"Direct bootstrap URL:     {base_url}/auth?token={cfg.access_token}", flush=True)
    else:
        print(f"Console login URL: {base_url}/ (use AGENTOS_ACCESS_TOKEN)", flush=True)

    if cfg.open_browser and cfg.env != "production":
        threading.Timer(0.8, lambda: webbrowser.open(f"{base_url}/auth?token={cfg.access_token}")).start()

    try:
        uvicorn.run(
            app,
            host=cfg.host,
            port=cfg.port,
            log_level=cfg.log_level.lower(),
            access_log=False,
            server_header=False,
            timeout_keep_alive=10,
            limit_concurrency=128,
        )
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        worker_thread.join(timeout=3.0)
        rt.shutdown()
        logger.info("agentos_stopped")


if __name__ == "__main__":
    main()
