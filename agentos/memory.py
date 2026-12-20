"""MemoryOS: 5-tier memory hierarchy, SQLite FTS5 search, LRU/LFU eviction, TTL, and summarization."""
from __future__ import annotations

import json
import re
import time
from typing import Any, Optional

from .db import Database
from .models import EvictionPolicy, MemoryTier

TIER_CAPACITY: dict[MemoryTier, int] = {
    MemoryTier.WORKING: 3,
    MemoryTier.SHORT_TERM: 12,
    MemoryTier.LONG_TERM: 100,
    MemoryTier.SHARED: 50,
    MemoryTier.PERSISTENT: 200,
}


def estimate_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4)


def _fts_safe_query(query: str) -> str:
    tokens = re.findall(r"[A-Za-z0-9_]{2,32}", query)
    if not tokens:
        return ""
    return " OR ".join(f'"{t}"*' for t in tokens[:8])


class MemoryOS:
    def __init__(self, db: Database, masker: Any | None = None) -> None:
        self.db = db
        self.masker = masker
        self.eviction_policy = EvictionPolicy.LRU
        self.evictions = 0
        self.hits = 0
        self.misses = 0
        self.summarized = 0
        self.expirations = 0
        self.tokens_saved = 0

    def set_policy(self, policy: EvictionPolicy) -> None:
        self.eviction_policy = policy

    def write(
        self,
        agent_id: Optional[int],
        role: str,
        tier: MemoryTier,
        content: str,
        importance: int = 2,
        ttl_seconds: Optional[int] = None,
        shared_with: Optional[list[str]] = None,
        commit: bool = False,
    ) -> dict[str, Any]:
        redacted_count = 0
        clean_content = content
        if self.masker is not None:
            clean_content, redacted_count = self.masker.mask_text(content)
        clean_content = clean_content[:2000]
        now = time.time()
        expires_ts = (now + ttl_seconds) if ttl_seconds else None
        tok_est = estimate_tokens(clean_content)
        shared_list = shared_with or []

        cur = self.db.conn.execute(
            """
            INSERT INTO memories(
                agent_id, role, tier, content, importance, access_count,
                created_ts, last_access_ts, expires_ts, shared_with, token_est, redacted_count
            ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?)
            """,
            (
                agent_id,
                role,
                tier.value,
                clean_content,
                max(1, min(5, int(importance))),
                now,
                now,
                expires_ts,
                json.dumps(shared_list),
                tok_est,
                redacted_count,
            ),
        )
        mem_id = cur.lastrowid
        self._expire_stale(now)
        self._enforce_capacity(agent_id, tier, now)
        if commit:
            self.db.conn.commit()
        return {
            "id": mem_id,
            "agent_id": agent_id,
            "role": role,
            "tier": tier.value,
            "content": clean_content,
            "importance": importance,
            "token_est": tok_est,
            "redacted_count": redacted_count,
            "expires_ts": expires_ts,
            "shared_with": shared_list,
        }

    def _expire_stale(self, now: float) -> int:
        cur = self.db.conn.execute(
            "DELETE FROM memories WHERE expires_ts IS NOT NULL AND expires_ts <= ?",
            (now,),
        )
        removed = cur.rowcount if cur.rowcount > 0 else 0
        self.expirations += removed
        return removed

    def _enforce_capacity(self, agent_id: Optional[int], tier: MemoryTier, now: float) -> int:
        cap = TIER_CAPACITY[tier]
        if tier in (MemoryTier.SHARED, MemoryTier.PERSISTENT) or agent_id is None:
            rows = self.db.conn.execute(
                "SELECT id, content, importance, access_count, last_access_ts, token_est FROM memories WHERE tier = ?",
                (tier.value,),
            ).fetchall()
        else:
            rows = self.db.conn.execute(
                "SELECT id, content, importance, access_count, last_access_ts, token_est FROM memories WHERE tier = ? AND agent_id = ?",
                (tier.value, agent_id),
            ).fetchall()

        overflow = len(rows) - cap
        if overflow <= 0:
            return 0

        if self.eviction_policy == EvictionPolicy.LRU:
            ordered = sorted(rows, key=lambda r: (r["last_access_ts"], r["importance"], r["id"]))
        else:
            ordered = sorted(rows, key=lambda r: (r["access_count"], r["importance"], r["last_access_ts"], r["id"]))

        victims = ordered[:overflow]
        evicted_texts: list[str] = []
        saved_toks = 0
        for v in victims:
            self.db.conn.execute("DELETE FROM memories WHERE id = ?", (v["id"],))
            evicted_texts.append(v["content"][:120])
            saved_toks += int(v["token_est"])
            self.evictions += 1

        if tier == MemoryTier.SHORT_TERM and evicted_texts and agent_id is not None:
            summary = self.summarize_texts(evicted_texts)
            summary_tok = estimate_tokens(summary)
            self.tokens_saved += max(0, saved_toks - summary_tok)
            self.summarized += 1
            self.db.conn.execute(
                """
                INSERT INTO memories(
                    agent_id, role, tier, content, importance, access_count,
                    created_ts, last_access_ts, expires_ts, shared_with, token_est, redacted_count
                ) VALUES (?, '', ?, ?, 3, 0, ?, ?, NULL, '[]', ?, 0)
                """,
                (agent_id, MemoryTier.LONG_TERM.value, summary, now, now, summary_tok),
            )
            self._enforce_capacity(agent_id, MemoryTier.LONG_TERM, now)
        return len(victims)

    @staticmethod
    def summarize_texts(items: list[str]) -> str:
        cleaned = [re.sub(r"\s+", " ", t).strip()[:80] for t in items if t.strip()]
        joined = " | ".join(cleaned[:5])
        return f"[Summary of {len(cleaned)} items] {joined}"[:360]

    def compress_agent(self, agent_id: int) -> dict[str, Any]:
        rows = self.db.conn.execute(
            "SELECT id, content, token_est FROM memories WHERE agent_id = ? AND tier = ? ORDER BY id ASC",
            (agent_id, MemoryTier.SHORT_TERM.value),
        ).fetchall()
        if len(rows) <= 1:
            return {"compressed": 0, "tokens_saved": 0}
        summary = self.summarize_texts([r["content"] for r in rows])
        old_tok = sum(int(r["token_est"]) for r in rows)
        new_tok = estimate_tokens(summary)
        now = time.time()
        for r in rows:
            self.db.conn.execute("DELETE FROM memories WHERE id = ?", (r["id"],))
        self.db.conn.execute(
            """
            INSERT INTO memories(
                agent_id, role, tier, content, importance, access_count,
                created_ts, last_access_ts, expires_ts, shared_with, token_est, redacted_count
            ) VALUES (?, '', ?, ?, 4, 0, ?, ?, NULL, '[]', ?, 0)
            """,
            (agent_id, MemoryTier.LONG_TERM.value, summary, now, now, new_tok),
        )
        saved = max(0, old_tok - new_tok)
        self.tokens_saved += saved
        self.summarized += 1
        self.evictions += len(rows)
        self.db.conn.commit()
        return {"compressed": len(rows), "tokens_saved": saved, "summary": summary}

    def search(
        self,
        query: str = "",
        tier: Optional[str] = None,
        agent_id: Optional[int] = None,
        viewer_role: Optional[str] = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        now = time.time()
        self._expire_stale(now)
        limit = max(1, min(int(limit), 100))
        safe_q = _fts_safe_query(query) if query.strip() else ""

        params: list[Any] = []
        clauses: list[str] = []
        if tier:
            clauses.append("m.tier = ?")
            params.append(tier)
        if agent_id is not None:
            clauses.append("(m.agent_id = ? OR m.tier = 'shared')")
            params.append(agent_id)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        if safe_q:
            sql = f"""
                SELECT m.*, bm25(memories_fts) AS rank
                FROM memories_fts f
                JOIN memories m ON m.id = f.rowid
                {where + (' AND ' if where else 'WHERE ')} memories_fts MATCH ?
                ORDER BY rank ASC, m.importance DESC
                LIMIT ?
            """
            params.extend([safe_q, limit])
        else:
            sql = f"""
                SELECT m.*, 0.0 AS rank
                FROM memories m
                {where}
                ORDER BY m.last_access_ts DESC, m.id DESC
                LIMIT ?
            """
            params.append(limit)

        rows = self.db.conn.execute(sql, params).fetchall()
        results: list[dict[str, Any]] = []
        for r in rows:
            shared = json.loads(r["shared_with"] or "[]")
            if r["tier"] == "shared" and viewer_role and shared and viewer_role not in shared:
                continue
            self.db.conn.execute(
                "UPDATE memories SET access_count = access_count + 1, last_access_ts = ? WHERE id = ?",
                (now, r["id"]),
            )
            results.append(
                {
                    "id": r["id"],
                    "agent_id": r["agent_id"],
                    "role": r["role"],
                    "tier": r["tier"],
                    "content": r["content"],
                    "importance": r["importance"],
                    "access_count": r["access_count"] + 1,
                    "created_ts": r["created_ts"],
                    "last_access_ts": now,
                    "expires_ts": r["expires_ts"],
                    "shared_with": shared,
                    "token_est": r["token_est"],
                    "redacted_count": r["redacted_count"],
                }
            )
        if results:
            self.hits += 1
        elif query.strip():
            self.misses += 1
        return results

    def assemble_context(
        self,
        agent_id: int,
        role: str,
        token_budget: int = 180,
    ) -> list[str]:
        now = time.time()
        self._expire_stale(now)
        rows = self.db.conn.execute(
            """
            SELECT id, tier, content, importance, shared_with, token_est, last_access_ts
            FROM memories
            WHERE agent_id = ? OR tier = 'shared'
            ORDER BY
                CASE tier WHEN 'working' THEN 0 WHEN 'short_term' THEN 1 WHEN 'long_term' THEN 2 WHEN 'shared' THEN 3 ELSE 4 END,
                importance DESC, last_access_ts DESC
            LIMIT 20
            """,
            (agent_id,),
        ).fetchall()
        out: list[str] = []
        used = 0
        for r in rows:
            shared = json.loads(r["shared_with"] or "[]")
            if r["tier"] == "shared" and shared and role not in shared:
                continue
            tok = int(r["token_est"])
            if used + tok > token_budget:
                continue
            out.append(r["content"])
            used += tok
            if len(out) >= 3:
                break
        return out

    def stats(self) -> dict[str, Any]:
        counts = {t.value: 0 for t in MemoryTier}
        tokens_by_tier = {t.value: 0 for t in MemoryTier}
        for r in self.db.conn.execute(
            "SELECT tier, COUNT(*) AS c, COALESCE(SUM(token_est), 0) AS t FROM memories GROUP BY tier"
        ).fetchall():
            counts[r["tier"]] = r["c"]
            tokens_by_tier[r["tier"]] = r["t"]
        return {
            "eviction_policy": self.eviction_policy.value,
            "capacity": {t.value: TIER_CAPACITY[t] for t in MemoryTier},
            "counts": counts,
            "total_entries": sum(counts.values()),
            "tokens_by_tier": tokens_by_tier,
            "evictions": self.evictions,
            "expirations": self.expirations,
            "summarized": self.summarized,
            "hits": self.hits,
            "misses": self.misses,
            "tokens_saved": self.tokens_saved,
        }

    def clear_all(self) -> None:
        self.db.conn.execute("DELETE FROM memories")
        self.db.conn.commit()

