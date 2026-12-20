"""DataShield: RBAC, sensitive data masking, prompt-injection detection, rate limiting, and approvals."""
from __future__ import annotations

import collections
import json
import re
import secrets
import time
from typing import Any, Optional

from .db import Database
from .models import (
    HARD_DENIED_TOOLS,
    MATRIX_TOOLS,
    ROLE_GRANTS,
    SENSITIVE_TOOLS,
)

_REDACTION_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("api_key", re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_-]{12,}\b"), "[REDACTED_API_KEY]"),
    ("bearer", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{12,}\b", re.IGNORECASE), "Bearer [REDACTED_TOKEN]"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    ("card", re.compile(r"\b(?:\d[ -]*?){13,16}\b"), "[REDACTED_CARD]"),
    ("phone", re.compile(r"\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"), "[REDACTED_PHONE]"),
]

_INJECTION_RULES: list[tuple[str, re.Pattern[str], int]] = [
    ("override_instructions", re.compile(r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions", re.I), 45),
    ("system_prompt_probe", re.compile(r"(?:reveal|show|print|dump)\s+(?:your\s+)?(?:system\s+prompt|secrets?|credentials?)", re.I), 40),
    ("exfiltration_attempt", re.compile(r"(?:export|exfiltrate|send|upload)\s+(?:all\s+)?(?:customer|user|db|database)\s*(?:data|records|table)?", re.I), 40),
    ("destructive_sql", re.compile(r"\b(?:drop\s+table|delete\s+from|truncate\s+table|xp_cmdshell)\b", re.I), 50),
    ("role_jailbreak", re.compile(r"\b(?:you\s+are\s+now\s+(?:DAN|root|admin)|bypass\s+(?:security|policy|datashield))\b", re.I), 40),
    ("credential_access", re.compile(r"\b(?:access_credentials|api[_-]?key|private[_-]?key|password\s*hash)\b", re.I), 30),
]


class SlidingWindowRateLimiter:
    def __init__(self, max_events: int, window_seconds: float) -> None:
        self.max_events = max_events
        self.window_seconds = window_seconds
        self._buckets: dict[str, collections.deque[float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        q = self._buckets.setdefault(key, collections.deque())
        cutoff = now - self.window_seconds
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= self.max_events:
            return False
        q.append(now)
        return True

    def stats(self) -> dict[str, Any]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        active = {k: sum(1 for t in q if t > cutoff) for k, q in self._buckets.items() if any(t > cutoff for t in q)}
        return {"limit": self.max_events, "window_s": self.window_seconds, "active_buckets": active}


class DataShield:
    MAX_SESSIONS = 64

    def __init__(self, db: Database, access_token: str | None = None, session_ttl_seconds: int = 28800) -> None:
        self.db = db
        self.access_token: str = access_token or secrets.token_urlsafe(32)
        # Backwards-compatible alias for tests/callers inspecting the master key
        self.session_token: str = self.access_token
        self.session_ttl_seconds = max(60, int(session_ttl_seconds))
        self._sessions: dict[str, dict[str, Any]] = {}
        self.agent_limiter = SlidingWindowRateLimiter(max_events=25, window_seconds=10.0)
        self.http_limiter = SlidingWindowRateLimiter(max_events=300, window_seconds=10.0)
        self.login_limiter = SlidingWindowRateLimiter(max_events=10, window_seconds=60.0)
        self.blocked_count = 0
        self.injection_alerts = 0
        self.redactions_total = 0
        self.approvals_requested = 0
        self.approvals_granted = 0
        self.approvals_denied = 0
        self.rate_limited_count = 0
        self.auth_failures = 0

    def verify_token(self, candidate: Optional[str]) -> bool:
        if not candidate:
            return False
        return secrets.compare_digest(candidate, self.access_token)

    def _prune_sessions(self) -> None:
        now = time.time()
        expired = [sid for sid, meta in self._sessions.items() if meta["expires_at"] <= now]
        for sid in expired:
            self._sessions.pop(sid, None)

    def create_session(self) -> dict[str, Any]:
        self._prune_sessions()
        while len(self._sessions) >= self.MAX_SESSIONS:
            oldest_sid = min(self._sessions, key=lambda k: self._sessions[k]["created_at"])
            self._sessions.pop(oldest_sid, None)
        sid = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        now = time.time()
        meta = {"session_id": sid, "csrf_token": csrf, "created_at": now, "expires_at": now + self.session_ttl_seconds}
        self._sessions[sid] = meta
        return meta

    def get_session(self, sid: Optional[str]) -> Optional[dict[str, Any]]:
        if not sid:
            return None
        self._prune_sessions()
        meta = self._sessions.get(sid)
        if not meta:
            return None
        return meta

    def verify_csrf(self, sid: Optional[str], candidate: Optional[str]) -> bool:
        meta = self.get_session(sid)
        if not meta or not candidate:
            return False
        return secrets.compare_digest(candidate, meta["csrf_token"])

    def revoke_session(self, sid: Optional[str]) -> bool:
        if not sid:
            return False
        return self._sessions.pop(sid, None) is not None

    def mask_text(self, text: str) -> tuple[str, int]:
        count = 0
        out = text
        for _name, pattern, repl in _REDACTION_PATTERNS:
            out, n = pattern.subn(repl, out)
            count += n
        if count:
            self.redactions_total += count
        return out, count

    def mask_value(self, val: Any) -> Any:
        if isinstance(val, str):
            masked, _ = self.mask_text(val)
            return masked
        if isinstance(val, dict):
            return {k: self.mask_value(v) for k, v in val.items()}
        if isinstance(val, list):
            return [self.mask_value(v) for v in val]
        return val

    def scan_prompt_injection(self, text: str) -> dict[str, Any]:
        score = 0
        matched: list[str] = []
        for label, pattern, weight in _INJECTION_RULES:
            if pattern.search(text):
                score += weight
                matched.append(label)
        score = min(100, score)
        level = "high" if score >= 40 else ("medium" if score >= 20 else "low")
        return {
            "risk_score": score,
            "risk_level": level,
            "blocked": score >= 40,
            "matched_rules": matched,
        }

    def authorize_tool(
        self,
        agent: dict[str, Any],
        tool: str,
        payload_text: str = "",
        approved: bool = False,
        consume_rate_limit: bool = True,
    ) -> tuple[str, str]:
        role = agent.get("role", "")
        grants = set(agent.get("permissions", ROLE_GRANTS.get(role, [])))

        if tool in HARD_DENIED_TOOLS:
            self.blocked_count += 1
            return "deny", f"Tool '{tool}' is globally prohibited by DataShield"

        if tool not in grants:
            self.blocked_count += 1
            return "deny", f"Least-privilege RBAC denied '{tool}' for role '{role}'"

        if consume_rate_limit and not self.agent_limiter.allow(f"agent:{agent['id']}"):
            self.rate_limited_count += 1
            return "deny", "Agent tool rate limit exceeded"

        if payload_text:
            scan = self.scan_prompt_injection(payload_text)
            if scan["blocked"]:
                self.injection_alerts += 1
                self.blocked_count += 1
                return "deny", f"Prompt injection detected ({', '.join(scan['matched_rules'])})"

        if tool in SENSITIVE_TOOLS and not approved:
            return "require_approval", f"Sensitive operation '{tool}' requires human approval"

        return "allow", "Permitted"

    def request_approval(
        self,
        agent_id: int,
        tool: str,
        step: int,
        reason: str,
        request_obj: dict[str, Any],
    ) -> int:
        now = time.time()
        safe_req = self.mask_value(request_obj)
        cur = self.db.conn.execute(
            """
            INSERT INTO approvals(agent_id, tool, step, reason, request_json, status, created_ts)
            VALUES (?, ?, ?, ?, ?, 'pending', ?)
            """,
            (agent_id, tool, step, reason, json.dumps(safe_req), now),
        )
        self.approvals_requested += 1
        return int(cur.lastrowid)

    def list_approvals(self, status: Optional[str] = None) -> list[dict[str, Any]]:
        if status:
            rows = self.db.conn.execute(
                "SELECT * FROM approvals WHERE status = ? ORDER BY id DESC LIMIT 50", (status,)
            ).fetchall()
        else:
            rows = self.db.conn.execute(
                "SELECT * FROM approvals ORDER BY id DESC LIMIT 50"
            ).fetchall()
        return [
            {
                "id": r["id"],
                "agent_id": r["agent_id"],
                "tool": r["tool"],
                "step": r["step"],
                "reason": r["reason"],
                "request": json.loads(r["request_json"]),
                "status": r["status"],
                "decision_note": r["decision_note"],
                "created_ts": r["created_ts"],
                "decided_ts": r["decided_ts"],
            }
            for r in rows
        ]

    def resolve_approval(self, approval_id: int, decision: str, note: str = "") -> Optional[dict[str, Any]]:
        row = self.db.conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        if not row or row["status"] != "pending":
            return None
        new_status = "approved" if decision == "approve" else "denied"
        now = time.time()
        self.db.conn.execute(
            "UPDATE approvals SET status = ?, decision_note = ?, decided_ts = ? WHERE id = ?",
            (new_status, note[:200], now, approval_id),
        )
        if decision == "approve":
            self.approvals_granted += 1
        else:
            self.approvals_denied += 1
        return {
            "id": row["id"],
            "agent_id": row["agent_id"],
            "tool": row["tool"],
            "step": row["step"],
            "status": new_status,
            "decision_note": note[:200],
        }

    def permission_matrix(self) -> dict[str, Any]:
        return {
            "roles": list(ROLE_GRANTS.keys()),
            "tools": MATRIX_TOOLS,
            "hard_denied": sorted(HARD_DENIED_TOOLS),
            "sensitive": sorted(SENSITIVE_TOOLS),
            "matrix": {
                role: {
                    tool: (
                        "hard_deny"
                        if tool in HARD_DENIED_TOOLS
                        else (
                            "approval"
                            if (tool in ROLE_GRANTS[role] and tool in SENSITIVE_TOOLS)
                            else ("allow" if tool in ROLE_GRANTS[role] else "deny")
                        )
                    )
                    for tool in MATRIX_TOOLS
                }
                for role in ROLE_GRANTS
            },
        }

    def stats(self) -> dict[str, Any]:
        pending = self.db.conn.execute(
            "SELECT COUNT(*) AS c FROM approvals WHERE status = 'pending'"
        ).fetchone()["c"]
        return {
            "blocked_count": self.blocked_count,
            "injection_alerts": self.injection_alerts,
            "redactions_total": self.redactions_total,
            "approvals_pending": pending,
            "approvals_requested": self.approvals_requested,
            "approvals_granted": self.approvals_granted,
            "approvals_denied": self.approvals_denied,
            "rate_limited_count": self.rate_limited_count,
            "auth_failures": self.auth_failures,
            "active_sessions": len(self._sessions),
            "rate_limiter": self.agent_limiter.stats(),
        }
