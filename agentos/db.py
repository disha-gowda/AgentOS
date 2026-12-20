"""SQLite storage layer: WAL mode, hash-chained audit events, checkpoints, idempotency, and FTS5 memory."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import sqlite3
import time
from typing import Any, Optional


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_event_hash(prev_hash: str, seq: int, agent_id: int, ts: float, kind: str, body_json: str) -> str:
    payload = f"{prev_hash}|{seq}|{agent_id}|{ts:.6f}|{kind}|{body_json}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class Database:
    GENESIS_HASH = "0" * 64

    def __init__(self, path: pathlib.Path | str) -> None:
        self.path = pathlib.Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False, timeout=15.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA busy_timeout=15000;")
        self.conn.execute("PRAGMA synchronous=NORMAL;")
        self.conn.execute("PRAGMA foreign_keys=ON;")
        self._init_schema()
        self._restrict_permissions()

    def _restrict_permissions(self) -> None:
        if os.name == "posix" and self.path.exists():
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                body TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id INTEGER NOT NULL,
                ts REAL NOT NULL,
                kind TEXT NOT NULL,
                msg TEXT NOT NULL,
                body TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_agent ON events(agent_id, seq);
            CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind, seq);

            CREATE TABLE IF NOT EXISTS checkpoints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id INTEGER NOT NULL,
                checkpoint_code TEXT NOT NULL,
                step INTEGER NOT NULL,
                ts REAL NOT NULL,
                snapshot_json TEXT NOT NULL,
                request_json TEXT,
                response_json TEXT,
                UNIQUE(agent_id, step)
            );
            CREATE INDEX IF NOT EXISTS idx_cp_agent ON checkpoints(agent_id, step);

            CREATE TABLE IF NOT EXISTS idempotency (
                op_key TEXT PRIMARY KEY,
                agent_id INTEGER NOT NULL,
                tool TEXT NOT NULL,
                step INTEGER NOT NULL,
                status TEXT NOT NULL,
                ts REAL NOT NULL,
                updated_ts REAL NOT NULL,
                request_json TEXT,
                response_json TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_idem_status ON idempotency(status);

            CREATE TABLE IF NOT EXISTS approvals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id INTEGER NOT NULL,
                tool TEXT NOT NULL,
                step INTEGER NOT NULL,
                reason TEXT NOT NULL,
                request_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                decision_note TEXT DEFAULT '',
                created_ts REAL NOT NULL,
                decided_ts REAL
            );
            CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);

            CREATE TABLE IF NOT EXISTS memories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id INTEGER,
                role TEXT NOT NULL DEFAULT '',
                tier TEXT NOT NULL,
                content TEXT NOT NULL,
                importance INTEGER NOT NULL DEFAULT 2,
                access_count INTEGER NOT NULL DEFAULT 0,
                created_ts REAL NOT NULL,
                last_access_ts REAL NOT NULL,
                expires_ts REAL,
                shared_with TEXT NOT NULL DEFAULT '[]',
                token_est INTEGER NOT NULL DEFAULT 0,
                redacted_count INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_mem_tier ON memories(tier, agent_id);
            CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
                content,
                content='memories',
                content_rowid='id'
            );

            CREATE TRIGGER IF NOT EXISTS memories_ai AFTER INSERT ON memories BEGIN
                INSERT INTO memories_fts(rowid, content) VALUES (new.id, new.content);
            END;
            CREATE TRIGGER IF NOT EXISTS memories_ad AFTER DELETE ON memories BEGIN
                INSERT INTO memories_fts(memories_fts, rowid, content) VALUES('delete', old.id, old.content);
            END;
            CREATE TRIGGER IF NOT EXISTS memories_au AFTER UPDATE ON memories BEGIN
                INSERT INTO memories_fts(memories_fts, rowid, content) VALUES('delete', old.id, old.content);
                INSERT INTO memories_fts(rowid, content) VALUES (new.id, new.content);
            END;
            """
        )
        self.conn.commit()

    def load_state(self) -> Optional[dict[str, Any]]:
        row = self.conn.execute("SELECT body FROM state WHERE id = 1").fetchone()
        return json.loads(row["body"]) if row else None

    def save_state(self, state: dict[str, Any], commit: bool = True) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO state(id, body) VALUES (1, ?)",
            (canonical_json(state),),
        )
        if commit:
            self.conn.commit()

    def append_event(
        self,
        agent_id: int,
        kind: str,
        msg: str,
        snapshot: dict[str, Any],
        extra: Optional[dict[str, Any]] = None,
        commit: bool = False,
    ) -> dict[str, Any]:
        ts = time.time()
        last = self.conn.execute(
            "SELECT seq, event_hash FROM events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = last["event_hash"] if last else self.GENESIS_HASH
        next_seq = (last["seq"] + 1) if last else 1

        body_obj: dict[str, Any] = {
            "time": ts,
            "kind": kind,
            "msg": msg,
            "snapshot": snapshot,
        }
        if extra:
            body_obj.update(extra)
        body_json = canonical_json(body_obj)
        ev_hash = compute_event_hash(prev_hash, next_seq, agent_id, ts, kind, body_json)

        self.conn.execute(
            """
            INSERT INTO events(seq, agent_id, ts, kind, msg, body, prev_hash, event_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (next_seq, agent_id, ts, kind, msg, body_json, prev_hash, ev_hash),
        )
        if commit:
            self.conn.commit()
        return {
            "seq": next_seq,
            "agent_id": agent_id,
            "prev_hash": prev_hash,
            "event_hash": ev_hash,
            **body_obj,
        }

    def get_events(
        self,
        limit: int = 50,
        offset: int = 0,
        agent_id: Optional[int] = None,
        kind: Optional[str] = None,
    ) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        clauses: list[str] = []
        params: list[Any] = []
        if agent_id is not None:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if kind:
            clauses.append("kind = ?")
            params.append(kind)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        total = self.conn.execute(f"SELECT COUNT(*) AS c FROM events {where}", params).fetchone()["c"]
        rows = self.conn.execute(
            f"SELECT seq, agent_id, prev_hash, event_hash, body FROM events {where} ORDER BY seq DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
        out = []
        for r in rows:
            body = json.loads(r["body"])
            out.append(
                {
                    "seq": r["seq"],
                    "agent_id": r["agent_id"],
                    "prev_hash": r["prev_hash"],
                    "event_hash": r["event_hash"],
                    **body,
                }
            )
        return out, total

    def get_agent_events_chronological(self, agent_id: int, limit: int = 300) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT seq, agent_id, prev_hash, event_hash, body
            FROM events WHERE agent_id = ?
            ORDER BY seq ASC LIMIT ?
            """,
            (agent_id, max(1, min(limit, 500))),
        ).fetchall()
        out = []
        for r in rows:
            body = json.loads(r["body"])
            out.append(
                {
                    "seq": r["seq"],
                    "agent_id": r["agent_id"],
                    "prev_hash": r["prev_hash"],
                    "event_hash": r["event_hash"],
                    **body,
                }
            )
        return out

    def verify_audit_chain(self) -> dict[str, Any]:
        rows = self.conn.execute(
            "SELECT seq, agent_id, ts, kind, body, prev_hash, event_hash FROM events ORDER BY seq ASC"
        ).fetchall()
        expected_prev = self.GENESIS_HASH
        for r in rows:
            if r["prev_hash"] != expected_prev:
                return {
                    "valid": False,
                    "checked": r["seq"] - 1,
                    "broken_seq": r["seq"],
                    "reason": "prev_hash mismatch",
                }
            calc = compute_event_hash(
                r["prev_hash"], r["seq"], r["agent_id"], r["ts"], r["kind"], r["body"]
            )
            if calc != r["event_hash"]:
                return {
                    "valid": False,
                    "checked": r["seq"] - 1,
                    "broken_seq": r["seq"],
                    "reason": "event_hash mismatch (row modified)",
                }
            expected_prev = r["event_hash"]
        return {
            "valid": True,
            "checked": len(rows),
            "head_hash": expected_prev,
            "broken_seq": None,
            "reason": "Audit hash chain intact",
        }

    def ping(self) -> bool:
        try:
            row = self.conn.execute("SELECT 1 AS ok").fetchone()
            return bool(row and row["ok"] == 1)
        except Exception:
            return False

    def backup_to(self, dest_path: pathlib.Path | str) -> str:
        dest = pathlib.Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        target = sqlite3.connect(str(dest))
        try:
            self.conn.backup(target)
        finally:
            target.close()
        if os.name == "posix" and dest.exists():
            try:
                os.chmod(dest, 0o600)
            except OSError:
                pass
        return str(dest)

    def close(self) -> None:
        self.conn.close()

