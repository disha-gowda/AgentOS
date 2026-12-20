"""Security and production regression tests for AgentOS."""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile

import pytest
from fastapi.testclient import TestClient

from agentos.engine import Runtime, _minimal_worker_env
from agentos.server import COOKIE_NAME, create_app

ROOT = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture()
def client():
    with tempfile.TemporaryDirectory() as tmp:
        rt = Runtime(pathlib.Path(tmp) / "sec.db", delay=0.01, model="")
        app = create_app(
            rt,
            allowed_hosts={"127.0.0.1:8765", "testserver"},
            require_auth=True,
            cookie_secure=False,
        )
        with TestClient(app) as tc:
            yield tc, rt
        rt.shutdown()


def _auth_headers(rt: Runtime) -> dict[str, str]:
    return {
        "X-AgentOS-Token": rt.security.access_token,
        "Origin": "http://testserver",
        "Content-Type": "application/json",
    }


def test_security_headers_and_login_screen(client) -> None:
    tc, rt = client
    r = tc.get("/health/live")
    assert r.status_code == 200
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert r.headers["cross-origin-opener-policy"] == "same-origin"
    assert r.headers["cross-origin-resource-policy"] == "same-origin"
    assert "camera=()" in r.headers["permissions-policy"]
    assert "x-request-id" in r.headers
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert "unsafe-inline" not in r.headers["content-security-policy"]
    assert "ws://testserver" in r.headers["content-security-policy"]
    assert r.headers["server"] == "AgentOS"

    # Unauthenticated / renders clean HTML sign-in page
    home = tc.get("/")
    assert home.status_code == 200
    assert "text/html" in home.headers["content-type"]
    assert "login-form" in home.text
    assert tc.get("/api/state").status_code == 401
    assert tc.get("/metrics").status_code == 401

    # Readiness probe reports DB and scheduler heartbeat status
    ready = tc.get("/health/ready")
    assert ready.status_code == 200
    assert ready.json()["db"] is True


def test_session_cookie_csrf_and_logout_lifecycle(client) -> None:
    tc, rt = client
    # Exchange master token via JSON body (never in URL)
    login = tc.post(
        "/api/auth/login",
        headers={"Origin": "http://testserver", "Content-Type": "application/json"},
        content=json.dumps({"token": rt.security.access_token}),
    )
    assert login.status_code == 200
    csrf = login.json()["csrf_token"]
    assert csrf
    cookie_val = login.cookies.get(COOKIE_NAME)
    assert cookie_val and cookie_val != rt.security.access_token  # Separate opaque session ID
    assert "httponly" in login.headers["set-cookie"].lower()
    assert "samesite=strict" in login.headers["set-cookie"].lower()

    # Cookie-authenticated POST without CSRF token must fail with 403
    no_csrf = tc.post(
        "/api/scenario",
        headers={"Origin": "http://testserver", "Content-Type": "application/json"},
        content="{}",
    )
    assert no_csrf.status_code == 403

    # With valid CSRF token succeeds
    ok = tc.post(
        "/api/scenario",
        headers={"Origin": "http://testserver", "Content-Type": "application/json", "X-CSRF-Token": csrf},
        content="{}",
    )
    assert ok.status_code == 200

    # Prometheus metrics accessible when authenticated
    m = tc.get("/metrics")
    assert m.status_code == 200
    assert "agentos_running_workers" in m.text

    # Logout revokes session server-side immediately
    out = tc.post(
        "/api/auth/logout",
        headers={"Origin": "http://testserver", "Content-Type": "application/json", "X-CSRF-Token": csrf},
        content="{}",
    )
    assert out.status_code == 200
    assert rt.security.get_session(cookie_val) is None


def test_login_brute_force_rate_limit(client) -> None:
    tc, _rt = client
    statuses = []
    for _ in range(12):
        r = tc.post(
            "/api/auth/login",
            headers={"Origin": "http://testserver", "Content-Type": "application/json"},
            content=json.dumps({"token": "wrong-token-value-12345"}),
        )
        statuses.append(r.status_code)
    assert 401 in statuses
    assert 429 in statuses


def test_host_origin_and_hsts_in_prod() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        rt = Runtime(pathlib.Path(tmp) / "prod.db", delay=0.01, model="")
        app = create_app(rt, allowed_hosts={"ops.example.com"}, require_auth=True, cookie_secure=True)
        try:
            with TestClient(app, base_url="https://ops.example.com") as tc:
                r = tc.get("/health/live")
                assert r.status_code == 200
                assert "strict-transport-security" in r.headers
                assert "wss://ops.example.com" in r.headers["content-security-policy"]
                assert tc.get("/health/live", headers={"Host": "evil.example"}).status_code == 403
                assert tc.post(
                    "/api/scenario",
                    headers={"Origin": "https://evil.example", "X-AgentOS-Token": rt.security.access_token},
                ).status_code == 403
        finally:
            rt.shutdown()


def test_strict_validation_and_unknown_agent_404(client) -> None:
    tc, rt = client
    hdr = _auth_headers(rt)

    assert tc.post("/api/agents/action", headers=hdr, content=json.dumps({"op": "pause", "agent_id": True})).status_code == 400
    assert tc.post("/api/agents", headers=hdr, content=json.dumps({"name": "X", "role": "finance", "token_budget": True})).status_code == 400
    assert tc.post("/api/agents/action", headers=hdr, content=json.dumps({"op": "pause", "agent_id": 1, "extra": 1})).status_code == 400
    assert tc.post("/api/agents/action", headers=hdr, content="[" * 40 + "]" * 40).status_code == 400
    assert tc.post("/api/agents/action", headers=hdr, content="a" * 20000).status_code == 413
    assert tc.post("/api/agents/action", headers=dict(hdr, **{"Content-Type": "text/plain"}), content='{"op":"pause","agent_id":1}').status_code == 415

    # Unknown agent returns 404
    assert tc.get("/api/timemachine/replay/99999", headers=hdr).status_code == 404
    assert tc.post("/api/memory/compress/99999", headers=hdr).status_code == 404

    # Hot backup endpoint works
    bk = tc.post("/api/system/backup", headers=hdr)
    assert bk.status_code == 200
    assert bk.json()["backup_file"].endswith(".db")


def test_worker_env_isolation_strips_secrets() -> None:
    old = os.environ.get("FAKE_API_KEY_TEST")
    os.environ["FAKE_API_KEY_TEST"] = "sk-should-not-leak-123456"
    try:
        env = _minimal_worker_env()
        assert "FAKE_API_KEY_TEST" not in env
        proc = subprocess.run(
            [sys.executable, "-I", "-c", "import os; print('LEAK' if 'FAKE_API_KEY_TEST' in os.environ else 'CLEAN')"],
            env=env,
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
        assert proc.stdout.strip() == "CLEAN"
    finally:
        if old is None:
            os.environ.pop("FAKE_API_KEY_TEST", None)
        else:
            os.environ["FAKE_API_KEY_TEST"] = old


def test_frontend_strict_csp_and_no_xss() -> None:
    for name in ("index.html", "login.html", "terms.html", "privacy.html"):
        html = (ROOT / "static" / name).read_text(encoding="utf-8")
        assert "onclick=" not in html.lower()
        assert "style=" not in html.lower()
        assert "\u2014" not in html  # No em dashes
        assert "stroke-linecap=\"round\"" not in html.lower()  # No Lucide-style rounded icons
    for name in ("app.js", "login.js"):
        js = (ROOT / "static" / name).read_text(encoding="utf-8")
        assert ".innerhtml" not in js.lower()
        assert ".outerhtml" not in js.lower()
        assert "document.write" not in js.lower()
        assert "eval(" not in js.lower()
        assert "style:" not in js.lower()
        assert "\u2014" not in js  # No em dashes
    import re as _re
    css_raw = (ROOT / "static" / "styles.css").read_text(encoding="utf-8").lower()
    css = _re.sub(r"/\*.*?\*/", "", css_raw, flags=_re.S)
    for banned in (
        "#a78bfa", "#7c58e8", "#ffffff", "#000000",
        "linear-gradient", "radial-gradient", "box-shadow",
        "backdrop-filter", "transition:", "@keyframes",
        "space grotesk", "\u2014",
    ):
        assert banned not in css, f"Found banned style token: {banned}"
    assert not _re.search(r'"inter"|\'inter\'|\bgeist\b', css)
    assert ".skeleton-block" in css


def test_legal_pages_accessible_without_auth(client) -> None:
    tc, _rt = client
    terms = tc.get("/terms")
    privacy = tc.get("/privacy")
    assert terms.status_code == 200 and "Terms of Use" in terms.text
    assert privacy.status_code == 200 and "Privacy Policy" in privacy.text
