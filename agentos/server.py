"""Production-hardened FastAPI + WebSocket control-center server for AgentOS."""
from __future__ import annotations

import asyncio
import json
import pathlib
import re
import secrets
import time
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError

from .engine import Runtime
from .scheduler import benchmark_policies
from .logging_utils import get_logger
from .models import (
    AddAgentRequest,
    AgentActionRequest,
    ApprovalDecisionRequest,
    EvictionPolicyRequest,
    FaultInjectRequest,
    ForkRequest,
    InjectionScanRequest,
    LoginRequest,
    MemoryWriteRequest,
    ReconcileDecisionRequest,
    SchedulerPolicyRequest,
    check_json_depth,
)

ROOT = pathlib.Path(__file__).resolve().parent.parent
STATIC_DIR = ROOT / "static"
COOKIE_NAME = "agentos_session"
ALLOWED_HOSTS = {"127.0.0.1:8765", "localhost:8765", "testserver"}
_REQ_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _extract_api_key(request: Request) -> Optional[str]:
    header_tok = request.headers.get("X-AgentOS-Token")
    if header_tok:
        return header_tok
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return None


def _allowed_origin(origin: Optional[str], host: str) -> bool:
    if not origin:
        return False
    return origin in (f"http://{host}", f"https://{host}")


def _build_csp(host: str, is_https: bool) -> str:
    ws_scheme = "wss" if is_https else "ws"
    connect = f"'self' {ws_scheme}://{host}" if host else "'self'"
    return (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        f"connect-src {connect}; "
        "frame-ancestors 'none'; "
        "base-uri 'none'; "
        "form-action 'self'"
    )


def create_app(
    rt: Runtime,
    allowed_hosts: set[str] | frozenset[str] | None = None,
    require_auth: bool = True,
    cookie_secure: bool = False,
    max_body_bytes: int = 16384,
    log_level: str = "INFO",
) -> FastAPI:
    hosts = set(allowed_hosts) if allowed_hosts is not None else set(ALLOWED_HOSTS)
    logger = get_logger("agentos.http", level=log_level)

    app = FastAPI(title="AgentOS", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.rt = rt
    app.state.require_auth = require_auth
    app.state.allowed_hosts = hosts
    app.state.cookie_secure = cookie_secure
    app.state.max_body_bytes = max_body_bytes

    def _authenticate_request(request: Request) -> tuple[bool, Optional[str]]:
        """Return (authenticated, auth_mode) where auth_mode in ('api_key', 'cookie', None)."""
        api_key = _extract_api_key(request)
        if api_key is not None:
            return (True, "api_key") if rt.security.verify_token(api_key) else (False, None)
        sid = request.cookies.get(COOKIE_NAME)
        if sid and rt.security.get_session(sid) is not None:
            return True, "cookie"
        return False, None

    def _set_session_cookie(resp: Response, sid: str) -> None:
        resp.set_cookie(
            COOKIE_NAME,
            sid,
            max_age=rt.security.session_ttl_seconds,
            httponly=True,
            samesite="strict",
            secure=app.state.cookie_secure,
            path="/",
        )

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        t0 = time.perf_counter()
        raw_req_id = request.headers.get("x-request-id", "")
        req_id = raw_req_id if _REQ_ID_RE.match(raw_req_id) else secrets.token_hex(8)
        host = request.headers.get("host", "")
        is_https = app.state.cookie_secure or request.url.scheme == "https"

        def apply_headers(resp: Response) -> Response:
            resp.headers["Server"] = "AgentOS"
            resp.headers["X-Request-ID"] = req_id
            resp.headers["X-Frame-Options"] = "DENY"
            resp.headers["X-Content-Type-Options"] = "nosniff"
            resp.headers["Referrer-Policy"] = "no-referrer"
            resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
            resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
            resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
            resp.headers["Cache-Control"] = "no-store"
            resp.headers["Content-Security-Policy"] = _build_csp(host if host in app.state.allowed_hosts else "", is_https)
            if is_https:
                resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
            return resp

        if host not in app.state.allowed_hosts:
            return apply_headers(JSONResponse({"error": "Invalid Host header"}, status_code=403))

        client_ip = request.client.host if request.client else "local"
        if not rt.security.http_limiter.allow(f"ip:{client_ip}"):
            return apply_headers(JSONResponse({"error": "Rate limit exceeded"}, status_code=429))

        path = request.url.path
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and path.startswith("/api/"):
            origin = request.headers.get("origin")
            has_api_key = _extract_api_key(request) is not None
            if origin is not None and not _allowed_origin(origin, host):
                return apply_headers(JSONResponse({"error": "Cross-origin request denied"}, status_code=403))
            if origin is None and not has_api_key and app.state.require_auth:
                return apply_headers(JSONResponse({"error": "Origin or token header required"}, status_code=403))

            content_len = request.headers.get("content-length")
            if content_len:
                try:
                    cl_val = int(content_len)
                except ValueError:
                    return apply_headers(JSONResponse({"error": "Invalid Content-Length"}, status_code=400))
                if cl_val > app.state.max_body_bytes:
                    return apply_headers(JSONResponse({"error": "Payload too large"}, status_code=413))
                if cl_val > 0:
                    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
                    if ctype != "application/json":
                        return apply_headers(JSONResponse({"error": "Content-Type must be application/json"}, status_code=415))
            elif request.headers.get("transfer-encoding", "").lower() == "chunked":
                ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
                if ctype != "application/json":
                    return apply_headers(JSONResponse({"error": "Content-Type must be application/json"}, status_code=415))

        response: Response = await call_next(request)
        apply_headers(response)
        dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if not path.startswith("/static/") and path not in ("/health", "/health/live"):
            logger.info(
                "http_request",
                extra={
                    "fields": {
                        "req_id": req_id,
                        "method": request.method,
                        "path": path,
                        "status": response.status_code,
                        "ms": dur_ms,
                    }
                },
            )
        return response

    def require_session(request: Request) -> None:
        if not app.state.require_auth:
            return
        ok, mode = _authenticate_request(request)
        if not ok:
            rt.security.auth_failures += 1
            raise HTTPException(status_code=401, detail="Unauthorized")
        # Double-submit CSRF enforcement for cookie-authenticated mutations
        if mode == "cookie" and request.method in ("POST", "PUT", "PATCH", "DELETE"):
            sid = request.cookies.get(COOKIE_NAME)
            csrf_hdr = request.headers.get("X-CSRF-Token")
            if not rt.security.verify_csrf(sid, csrf_hdr):
                raise HTTPException(status_code=403, detail="CSRF token invalid or missing")

    async def read_bounded_body(request: Request) -> bytes:
        chunks: list[bytes] = []
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > app.state.max_body_bytes:
                raise HTTPException(status_code=413, detail="Payload too large")
            chunks.append(chunk)
        return b"".join(chunks)

    async def parse_strict_json(request: Request, model_cls):
        raw = await read_bounded_body(request)
        if not raw:
            raise HTTPException(status_code=400, detail="Empty body")
        try:
            data = json.loads(raw.decode("utf-8"))
            check_json_depth(data, max_depth=16)
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise HTTPException(status_code=400, detail="Invalid JSON payload")
        try:
            return model_cls.model_validate(data)
        except ValidationError:
            raise HTTPException(status_code=400, detail="Invalid request fields")

    # --- Health & readiness probes (public minimal payload) ---

    @app.get("/health")
    @app.get("/health/live")
    def health_live():
        return {"status": "ok"}

    @app.get("/health/ready")
    def health_ready():
        db_ok = rt.db.ping()
        heartbeat_age = time.time() - rt.last_tick_ts
        ready = db_ok and (heartbeat_age < 30.0)
        return JSONResponse(
            {"status": "ready" if ready else "degraded", "db": db_ok, "scheduler_age_s": round(heartbeat_age, 2)},
            status_code=200 if ready else 503,
        )

    @app.get("/metrics", dependencies=[Depends(require_session)])
    def metrics():
        return PlainTextResponse(rt.prometheus_metrics(), media_type="text/plain; version=0.0.4; charset=utf-8")

    # --- Auth & session management ---

    @app.get("/auth")
    def auth_bootstrap(token: str = Query(default="", max_length=256)):
        if not rt.security.verify_token(token):
            rt.security.auth_failures += 1
            raise HTTPException(status_code=403, detail="Invalid bootstrap token")
        sess = rt.security.create_session()
        resp = RedirectResponse(url="/", status_code=302)
        _set_session_cookie(resp, sess["session_id"])
        return resp

    @app.post("/api/auth/login")
    async def auth_login(request: Request):
        client_ip = request.client.host if request.client else "local"
        if not rt.security.login_limiter.allow(f"login:{client_ip}"):
            raise HTTPException(status_code=429, detail="Too many login attempts; wait 60 seconds")
        req: LoginRequest = await parse_strict_json(request, LoginRequest)
        if not rt.security.verify_token(req.token):
            rt.security.auth_failures += 1
            raise HTTPException(status_code=401, detail="Invalid access token")
        sess = rt.security.create_session()
        resp = JSONResponse({"ok": True, "csrf_token": sess["csrf_token"], "expires_at": sess["expires_at"]})
        _set_session_cookie(resp, sess["session_id"])
        return resp

    @app.post("/api/auth/logout", dependencies=[Depends(require_session)])
    def auth_logout(request: Request):
        sid = request.cookies.get(COOKIE_NAME)
        rt.security.revoke_session(sid)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(COOKIE_NAME, path="/")
        return resp

    @app.get("/api/auth/me", dependencies=[Depends(require_session)])
    def auth_me(request: Request):
        sid = request.cookies.get(COOKIE_NAME)
        sess = rt.security.get_session(sid)
        if sess:
            return {"authenticated": True, "csrf_token": sess["csrf_token"], "expires_at": sess["expires_at"]}
        return {"authenticated": True, "csrf_token": None, "mode": "api_key"}

    # --- UI pages & static assets ---

    @app.get("/terms")
    def terms_page():
        return FileResponse(STATIC_DIR / "terms.html", media_type="text/html; charset=utf-8")

    @app.get("/privacy")
    def privacy_page():
        return FileResponse(STATIC_DIR / "privacy.html", media_type="text/html; charset=utf-8")

    @app.get("/")
    def index(request: Request):
        if app.state.require_auth:
            ok, _mode = _authenticate_request(request)
            if not ok:
                return FileResponse(STATIC_DIR / "login.html", media_type="text/html; charset=utf-8")
        return FileResponse(STATIC_DIR / "index.html", media_type="text/html; charset=utf-8")

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    # --- Core State & Audit Events ---

    @app.get("/api/state", dependencies=[Depends(require_session)])
    def get_state():
        return rt.snapshot()

    @app.get("/api/events", dependencies=[Depends(require_session)])
    def get_events(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=100000),
        agent_id: Optional[int] = Query(default=None, ge=1),
        kind: Optional[str] = Query(default=None, max_length=32),
    ):
        with rt.lock:
            items, total = rt.db.get_events(limit=limit, offset=offset, agent_id=agent_id, kind=kind)
        return {"events": items, "total": total, "limit": limit, "offset": offset}

    @app.post("/api/system/backup", dependencies=[Depends(require_session)])
    def system_backup():
        path = rt.backup_database()
        return {"ok": True, "backup_file": pathlib.Path(path).name}

    # --- Agents & Scenario ---

    @app.post("/api/scenario", dependencies=[Depends(require_session)])
    def run_scenario():
        rt.scenario()
        return {"ok": True}

    @app.post("/api/agents/start-five", dependencies=[Depends(require_session)])
    def start_five_agents():
        agents = rt.start_five_agents()
        return {"ok": True, "agents": agents}

    @app.post("/api/demo/guided", dependencies=[Depends(require_session)])
    def run_guided_demo():
        return rt.run_guided_demo()

    @app.post("/api/agents", dependencies=[Depends(require_session)])
    async def create_agent(request: Request):
        req: AddAgentRequest = await parse_strict_json(request, AddAgentRequest)
        try:
            with rt.lock:
                agent = rt.add_agent(
                    name=req.name,
                    role=req.role,
                    token_budget=req.token_budget,
                    priority=req.priority,
                    total=req.total,
                    memory_limit_mb=req.memory_limit_mb,
                    deadline_seconds=req.deadline_seconds,
                    use_model=req.use_model,
                )
                rt.save()
            return {"ok": True, "agent": agent}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/agents/action", dependencies=[Depends(require_session)])
    async def agent_action(request: Request):
        req: AgentActionRequest = await parse_strict_json(request, AgentActionRequest)
        try:
            agent = rt.agent_action(req.op, req.agent_id)
            return {"ok": True, "agent": agent}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/emergency-stop", dependencies=[Depends(require_session)])
    def emergency_stop():
        return rt.emergency_stop()

    @app.post("/api/resume-system", dependencies=[Depends(require_session)])
    def resume_system():
        rt.resume_system()
        return {"ok": True}

    # --- Scheduler ---

    @app.post("/api/scheduler/policy", dependencies=[Depends(require_session)])
    async def set_scheduler_policy(request: Request):
        req: SchedulerPolicyRequest = await parse_strict_json(request, SchedulerPolicyRequest)
        rt.set_scheduler_policy(req.policy)
        return {"ok": True, "policy": req.policy.value}

    @app.get("/api/scheduler/benchmark", dependencies=[Depends(require_session)])
    def scheduler_benchmark():
        with rt.lock:
            mw = rt.max_workers
        return {"max_workers": mw, "results": benchmark_policies(max_workers=mw)}

    # --- MemoryOS ---

    @app.get("/api/memory", dependencies=[Depends(require_session)])
    def search_memory(
        q: str = Query(default="", max_length=120),
        tier: Optional[str] = Query(default=None, max_length=20),
        agent_id: Optional[int] = Query(default=None, ge=1),
        limit: int = Query(default=40, ge=1, le=100),
    ):
        with rt.lock:
            items = rt.memory.search(query=q, tier=tier, agent_id=agent_id, limit=limit)
            stats = rt.memory.stats()
        return {"items": items, "stats": stats}

    @app.post("/api/memory", dependencies=[Depends(require_session)])
    async def write_memory(request: Request):
        req: MemoryWriteRequest = await parse_strict_json(request, MemoryWriteRequest)
        with rt.lock:
            role = ""
            if req.agent_id:
                ag = rt._agent_by_id(req.agent_id)
                if not ag:
                    raise HTTPException(status_code=404, detail="Agent not found")
                role = ag["role"]
            entry = rt.memory.write(
                agent_id=req.agent_id,
                role=role,
                tier=req.tier,
                content=req.content,
                importance=req.importance,
                ttl_seconds=req.ttl_seconds,
                shared_with=req.shared_with,
                commit=True,
            )
        return {"ok": True, "entry": entry}

    @app.post("/api/memory/policy", dependencies=[Depends(require_session)])
    async def set_eviction_policy(request: Request):
        req: EvictionPolicyRequest = await parse_strict_json(request, EvictionPolicyRequest)
        rt.set_eviction_policy(req.policy)
        return {"ok": True, "policy": req.policy.value}

    @app.post("/api/memory/compress/{agent_id}", dependencies=[Depends(require_session)])
    def compress_memory(agent_id: int = Path(..., ge=1, le=1_000_000)):
        if not rt.agent_exists(agent_id):
            raise HTTPException(status_code=404, detail="Agent not found")
        with rt.lock:
            result = rt.memory.compress_agent(agent_id)
        return {"ok": True, **result}

    # --- TimeMachine ---

    @app.get("/api/timemachine/replay/{agent_id}", dependencies=[Depends(require_session)])
    def replay_agent(agent_id: int = Path(..., ge=1, le=1_000_000)):
        if not rt.agent_exists(agent_id):
            raise HTTPException(status_code=404, detail="Agent not found")
        with rt.lock:
            return rt.timemachine.replay_agent(agent_id)

    @app.get("/api/timemachine/diff", dependencies=[Depends(require_session)])
    def diff_agents(
        left_id: int = Query(..., ge=1, le=1_000_000),
        right_id: int = Query(..., ge=1, le=1_000_000),
    ):
        with rt.lock:
            return rt.timemachine.diff_agents(left_id, right_id)

    @app.post("/api/timemachine/fork", dependencies=[Depends(require_session)])
    async def fork_agent(request: Request):
        req: ForkRequest = await parse_strict_json(request, ForkRequest)
        try:
            agent = rt.fork_agent(req.agent_id, req.checkpoint_step, req.name)
            return {"ok": True, "agent": agent}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/timemachine/reconcile", dependencies=[Depends(require_session)])
    async def reconcile_op(request: Request):
        req: ReconcileDecisionRequest = await parse_strict_json(request, ReconcileDecisionRequest)
        try:
            return {"ok": True, **rt.reconcile_op(req.op_key, req.resolution)}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    # --- DataShield ---

    @app.get("/api/security/matrix", dependencies=[Depends(require_session)])
    def security_matrix():
        return rt.security.permission_matrix()

    @app.get("/api/security/approvals", dependencies=[Depends(require_session)])
    def security_approvals():
        with rt.lock:
            return {"approvals": rt.security.list_approvals()}

    @app.post("/api/security/approvals", dependencies=[Depends(require_session)])
    async def decide_approval(request: Request):
        req: ApprovalDecisionRequest = await parse_strict_json(request, ApprovalDecisionRequest)
        try:
            res = rt.resolve_approval(req.approval_id, req.decision, req.note)
            return {"ok": True, "approval": res}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/security/scan", dependencies=[Depends(require_session)])
    async def scan_injection(request: Request):
        req: InjectionScanRequest = await parse_strict_json(request, InjectionScanRequest)
        masked, redactions = rt.security.mask_text(req.text)
        scan = rt.security.scan_prompt_injection(req.text)
        return {**scan, "masked_preview": masked, "redactions": redactions}

    @app.get("/api/security/verify-audit", dependencies=[Depends(require_session)])
    def verify_audit():
        with rt.lock:
            return rt.db.verify_audit_chain()

    # --- Failure Simulator & Benchmarks ---

    @app.post("/api/faults/inject", dependencies=[Depends(require_session)])
    async def inject_fault(request: Request):
        req: FaultInjectRequest = await parse_strict_json(request, FaultInjectRequest)
        try:
            return {"ok": True, **rt.inject_fault(req.fault, req.agent_id)}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/api/benchmarks", dependencies=[Depends(require_session)])
    def benchmarks():
        with rt.lock:
            return rt.benchmark_report()

    # --- Live WebSocket Stream (session cookie validated per frame) ---

    @app.websocket("/ws")
    async def ws_stream(websocket: WebSocket):
        host = websocket.headers.get("host", "")
        origin = websocket.headers.get("origin")
        if host not in app.state.allowed_hosts:
            await websocket.close(code=1008)
            return
        if origin is not None and not _allowed_origin(origin, host):
            await websocket.close(code=1008)
            return
        sid = websocket.cookies.get(COOKIE_NAME)
        if app.state.require_auth and rt.security.get_session(sid) is None:
            await websocket.close(code=1008)
            return
        await websocket.accept()
        try:
            while True:
                if app.state.require_auth and rt.security.get_session(sid) is None:
                    await websocket.close(code=1008)
                    return
                await websocket.send_json(rt.snapshot())
                await asyncio.sleep(1.0)
        except (WebSocketDisconnect, Exception):
            pass

    return app
