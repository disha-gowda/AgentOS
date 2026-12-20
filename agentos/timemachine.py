"""TimeMachine: Checkpoints, idempotency ledger, ambiguous reconciliation, and zero-cost replay."""
from __future__ import annotations

import json
import time
from typing import Any, Optional

from .db import Database


class TimeMachine:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.replays_executed = 0
        self.duplicates_prevented = 0
        self.tokens_saved_by_replay = 0
        self.checkpoints_saved = 0

    @staticmethod
    def op_key(agent_code: str, step: int, tool: str) -> str:
        return f"{agent_code}:step-{step:03d}:{tool}"

    def save_checkpoint(
        self,
        agent: dict[str, Any],
        request_obj: Optional[dict[str, Any]] = None,
        response_obj: Optional[Any] = None,
    ) -> str:
        cp_code = f"CP-{agent['id']:02d}-{agent['step']:03d}"
        agent["checkpoint_id"] = cp_code
        now = time.time()
        self.db.conn.execute(
            """
            INSERT OR REPLACE INTO checkpoints(
                agent_id, checkpoint_code, step, ts, snapshot_json, request_json, response_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                agent["id"],
                cp_code,
                agent["step"],
                now,
                json.dumps(agent),
                json.dumps(request_obj) if request_obj is not None else None,
                json.dumps(response_obj) if response_obj is not None else None,
            ),
        )
        self.checkpoints_saved += 1
        return cp_code

    def get_checkpoints(self, agent_id: int) -> list[dict[str, Any]]:
        rows = self.db.conn.execute(
            "SELECT * FROM checkpoints WHERE agent_id = ? ORDER BY step ASC",
            (agent_id,),
        ).fetchall()
        return [
            {
                "id": r["id"],
                "agent_id": r["agent_id"],
                "checkpoint_code": r["checkpoint_code"],
                "step": r["step"],
                "ts": r["ts"],
                "snapshot": json.loads(r["snapshot_json"]),
                "request": json.loads(r["request_json"]) if r["request_json"] else None,
                "response": json.loads(r["response_json"]) if r["response_json"] else None,
            }
            for r in rows
        ]

    def get_checkpoint(self, agent_id: int, step: int) -> Optional[dict[str, Any]]:
        row = self.db.conn.execute(
            "SELECT * FROM checkpoints WHERE agent_id = ? AND step = ?",
            (agent_id, step),
        ).fetchone()
        if not row:
            return None
        return {
            "agent_id": row["agent_id"],
            "checkpoint_code": row["checkpoint_code"],
            "step": row["step"],
            "ts": row["ts"],
            "snapshot": json.loads(row["snapshot_json"]),
            "request": json.loads(row["request_json"]) if row["request_json"] else None,
            "response": json.loads(row["response_json"]) if row["response_json"] else None,
        }

    def lookup_op(self, op_key: str) -> Optional[dict[str, Any]]:
        row = self.db.conn.execute("SELECT * FROM idempotency WHERE op_key = ?", (op_key,)).fetchone()
        if not row:
            return None
        return {
            "op_key": row["op_key"],
            "agent_id": row["agent_id"],
            "tool": row["tool"],
            "step": row["step"],
            "status": row["status"],
            "ts": row["ts"],
            "updated_ts": row["updated_ts"],
            "request": json.loads(row["request_json"]) if row["request_json"] else None,
            "response": json.loads(row["response_json"]) if row["response_json"] else None,
        }

    def prepare_op(self, op_key: str, agent_id: int, tool: str, step: int, request_obj: dict[str, Any]) -> None:
        now = time.time()
        self.db.conn.execute(
            """
            INSERT OR REPLACE INTO idempotency(op_key, agent_id, tool, step, status, ts, updated_ts, request_json, response_json)
            VALUES (?, ?, ?, ?, 'prepared', ?, ?, ?, NULL)
            """,
            (op_key, agent_id, tool, step, now, now, json.dumps(request_obj)),
        )

    def commit_op(self, op_key: str, response_obj: Any) -> None:
        now = time.time()
        self.db.conn.execute(
            "UPDATE idempotency SET status = 'committed', updated_ts = ?, response_json = ? WHERE op_key = ?",
            (now, json.dumps(response_obj), op_key),
        )

    def mark_ambiguous(self, op_key: str) -> None:
        now = time.time()
        self.db.conn.execute(
            "UPDATE idempotency SET status = 'ambiguous', updated_ts = ? WHERE op_key = ?",
            (now, op_key),
        )

    def delete_op(self, op_key: str) -> None:
        self.db.conn.execute("DELETE FROM idempotency WHERE op_key = ?", (op_key,))

    def list_ambiguous(self) -> list[dict[str, Any]]:
        rows = self.db.conn.execute(
            "SELECT * FROM idempotency WHERE status = 'ambiguous' ORDER BY updated_ts DESC LIMIT 50"
        ).fetchall()
        return [
            {
                "op_key": r["op_key"],
                "agent_id": r["agent_id"],
                "tool": r["tool"],
                "step": r["step"],
                "status": r["status"],
                "updated_ts": r["updated_ts"],
                "request": json.loads(r["request_json"]) if r["request_json"] else None,
            }
            for r in rows
        ]

    def replay_agent(self, agent_id: int) -> dict[str, Any]:
        events = self.db.get_agent_events_chronological(agent_id, limit=400)
        checkpoints = self.get_checkpoints(agent_id)
        replayed_steps = sum(1 for e in events if "response" in e)
        self.replays_executed += 1
        saved = replayed_steps * 160
        self.tokens_saved_by_replay += saved
        return {
            "agent_id": agent_id,
            "deterministic": True,
            "fresh_worker_calls": 0,
            "api_tokens_spent": 0,
            "api_tokens_saved": saved,
            "events": events,
            "checkpoints": checkpoints,
        }

    def diff_agents(self, left_id: int, right_id: int) -> dict[str, Any]:
        """Compare recorded checkpoints step-by-step between two agents (e.g., original vs fork)."""
        left_cps = {cp["step"]: cp for cp in self.get_checkpoints(left_id)}
        right_cps = {cp["step"]: cp for cp in self.get_checkpoints(right_id)}
        all_steps = sorted(set(left_cps) | set(right_cps))

        rows: list[dict[str, Any]] = []
        counts = {"matched": 0, "diverged": 0, "only_left": 0, "only_right": 0}
        for step in all_steps:
            lc = left_cps.get(step)
            rc = right_cps.get(step)
            if lc and rc:
                l_resp = lc.get("response")
                r_resp = rc.get("response")
                same = l_resp == r_resp
                status = "matched" if same else "diverged"
            elif lc:
                l_resp, r_resp, status = lc.get("response"), None, "only_left"
            else:
                l_resp, r_resp, status = None, rc.get("response"), "only_right"
            counts[status] += 1
            rows.append(
                {
                    "step": step,
                    "status": status,
                    "left_checkpoint": lc["checkpoint_code"] if lc else None,
                    "right_checkpoint": rc["checkpoint_code"] if rc else None,
                    "left_response": l_resp,
                    "right_response": r_resp,
                }
            )
        return {
            "left_id": left_id,
            "right_id": right_id,
            "summary": counts,
            "steps": rows,
        }

    def stats(self) -> dict[str, Any]:
        ambiguous = self.db.conn.execute(
            "SELECT COUNT(*) AS c FROM idempotency WHERE status = 'ambiguous'"
        ).fetchone()["c"]
        committed = self.db.conn.execute(
            "SELECT COUNT(*) AS c FROM idempotency WHERE status = 'committed'"
        ).fetchone()["c"]
        return {
            "checkpoints_saved": self.checkpoints_saved,
            "committed_ops": committed,
            "ambiguous_ops": ambiguous,
            "duplicates_prevented": self.duplicates_prevented,
            "replays_executed": self.replays_executed,
            "tokens_saved_by_replay": self.tokens_saved_by_replay,
        }

