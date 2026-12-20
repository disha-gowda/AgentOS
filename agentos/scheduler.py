"""Scheduler (FCFS, RR, PRIORITY, SJF, MLFQ, COST_AWARE) and Wait-For Graph deadlock detector."""
from __future__ import annotations

import heapq
import time
from typing import Any

from .models import SchedulerPolicy, TOOL_ESTIMATED_MS, TOKENS_PER_STEP


def compute_priority_key(
    agent: dict[str, Any],
    policy: SchedulerPolicy,
    now: float | None = None,
) -> tuple[Any, ...]:
    """Return a min-heap sort key (smaller executes first) for the selected scheduling policy."""
    now = now if now is not None else time.time()
    aid = int(agent["id"])
    age = int(agent.get("age", 0))
    prio = int(agent.get("priority", 2))
    seq_order = int(agent.get("enqueued_seq", aid))
    role_tool = agent.get("role_tool", agent.get("role", "extract"))
    est_ms = int(agent.get("estimated_step_ms") or TOOL_ESTIMATED_MS.get(role_tool, 800))

    if policy == SchedulerPolicy.FCFS:
        return (seq_order, aid)

    if policy == SchedulerPolicy.RR:
        return (int(agent.get("last_run_tick", 0)), seq_order, aid)

    if policy == SchedulerPolicy.PRIORITY:
        score = prio * 4 + age
        return (-score, seq_order, aid)

    if policy == SchedulerPolicy.SJF:
        effective = max(1, est_ms - age * 60)
        return (effective, -prio, aid)

    if policy == SchedulerPolicy.MLFQ:
        level = int(agent.get("queue_level", 0))
        if age >= 8:
            level = 0
        return (level, -prio, seq_order, aid)

    budget = max(1, int(agent.get("token_budget", 1)))
    remaining_ratio = max(0.0, (budget - int(agent.get("tokens_used", 0))) / budget)
    deadline_bonus = 0.0
    deadline_ts = agent.get("deadline_ts")
    if deadline_ts is not None:
        secs_left = max(1.0, float(deadline_ts) - now)
        deadline_bonus = min(10.0, 120.0 / secs_left)
    token_efficiency = 1.0 / max(1.0, TOKENS_PER_STEP / 160.0)
    score = (prio * 3.0) + (age * 0.8) + (remaining_ratio * 2.5) + deadline_bonus + token_efficiency
    return (-score, seq_order, aid)


def rank_agents(
    queue: list[dict[str, Any]],
    policy: SchedulerPolicy,
    now: float | None = None,
) -> tuple[list[dict[str, Any]], float]:
    """Rank runnable agents using a binary min-heap (heapq). Returns (ordered_agents, overhead_ms)."""
    t0 = time.perf_counter()
    heap: list[tuple[tuple[Any, ...], int, dict[str, Any]]] = []
    for idx, agent in enumerate(queue):
        key = compute_priority_key(agent, policy, now=now)
        heapq.heappush(heap, (key, idx, agent))
    ordered = [heapq.heappop(heap)[2] for _ in range(len(heap))]
    overhead_ms = (time.perf_counter() - t0) * 1000.0
    return ordered, overhead_ms


class WaitForGraph:
    """Directed Wait-For Graph over agents and exclusive resources with DFS cycle detection."""

    def __init__(self) -> None:
        self.held: dict[int, set[str]] = {}
        self.waiting: dict[int, str] = {}

    def sync(self, held_map: dict[int, set[str]], waiting_map: dict[int, str]) -> None:
        self.held = {k: set(v) for k, v in held_map.items() if v}
        self.waiting = dict(waiting_map)

    def edges(self) -> list[dict[str, Any]]:
        owner_of: dict[str, int] = {}
        for aid, resources in self.held.items():
            for res in resources:
                owner_of[res] = aid

        edge_list: list[dict[str, Any]] = []
        for waiter, res in self.waiting.items():
            holder = owner_of.get(res)
            if holder is not None and holder != waiter:
                edge_list.append({"from": waiter, "to": holder, "resource": res})
        return edge_list

    def find_cycle(self) -> list[dict[str, Any]] | None:
        adj: dict[int, list[dict[str, Any]]] = {}
        for e in self.edges():
            adj.setdefault(e["from"], []).append(e)

        color: dict[int, int] = {}
        edge_stack: list[dict[str, Any]] = []
        node_index: dict[int, int] = {}

        def dfs(u: int) -> list[dict[str, Any]] | None:
            color[u] = 1
            for e in adj.get(u, []):
                v = e["to"]
                edge_stack.append(e)
                if color.get(v, 0) == 1:
                    start_idx = node_index[v]
                    return edge_stack[start_idx:]
                if color.get(v, 0) == 0:
                    node_index[v] = len(edge_stack)
                    found = dfs(v)
                    if found:
                        return found
                edge_stack.pop()
            color[u] = 2
            return None

        for node in list(adj.keys()):
            if color.get(node, 0) == 0:
                node_index[node] = 0
                edge_stack.clear()
                found = dfs(node)
                if found:
                    return found
        return None

    def pick_victim(self, cycle_edges: list[dict[str, Any]], agents_by_id: dict[int, dict[str, Any]]) -> int:
        involved = sorted({e["from"] for e in cycle_edges} | {e["to"] for e in cycle_edges})

        def victim_key(aid: int) -> tuple[int, int, int]:
            a = agents_by_id.get(aid, {})
            return (int(a.get("priority", 2)), int(a.get("step", 0)), -aid)

        return min(involved, key=victim_key)

    def snapshot(self) -> dict[str, Any]:
        return {
            "held": {str(k): sorted(v) for k, v in self.held.items()},
            "waiting": {str(k): v for k, v in self.waiting.items()},
            "edges": self.edges(),
        }


def benchmark_policies(max_workers: int = 3) -> list[dict[str, Any]]:
    """Deterministically simulate a 5-agent workload across all 6 scheduling policies.

    Measures makespan, average/max wait ticks (starvation), average turnaround, and heapq overhead.
    """
    base_now = 1_700_000_000.0
    template = [
        {"id": 1, "name": "Research", "priority": 1, "total": 10, "role_tool": "search_web", "token_budget": 4000, "deadline_ts": base_now + 600},
        {"id": 2, "name": "Finance", "priority": 3, "total": 8, "role_tool": "extract", "token_budget": 4000, "deadline_ts": base_now + 120},
        {"id": 3, "name": "Database", "priority": 3, "total": 9, "role_tool": "read_customer_db", "token_budget": 4000, "deadline_ts": base_now + 180},
        {"id": 4, "name": "Coding", "priority": 2, "total": 7, "role_tool": "code_analyze", "token_budget": 4000, "deadline_ts": base_now + 300},
        {"id": 5, "name": "Email", "priority": 2, "total": 6, "role_tool": "draft", "token_budget": 4000, "deadline_ts": base_now + 90},
    ]

    results: list[dict[str, Any]] = []
    for policy in SchedulerPolicy:
        agents = [
            {
                **t,
                "step": 0,
                "age": 0,
                "enqueued_seq": t["id"],
                "last_run_tick": 0,
                "queue_level": 0,
                "tokens_used": 0,
                "estimated_step_ms": TOOL_ESTIMATED_MS.get(t["role_tool"], 800),
                "total_wait_ticks": 0,
                "max_wait_ticks": 0,
                "finish_tick": 0,
            }
            for t in template
        ]
        tick = 0
        total_overhead_ms = 0.0
        while any(a["step"] < a["total"] for a in agents) and tick < 200:
            tick += 1
            runnable = [a for a in agents if a["step"] < a["total"]]
            ordered, overhead_ms = rank_agents(runnable, policy, now=base_now + tick)
            total_overhead_ms += overhead_ms
            dispatched = ordered[:max_workers]
            dispatched_ids = {a["id"] for a in dispatched}

            for a in runnable:
                if a["id"] in dispatched_ids:
                    a["step"] += 1
                    a["tokens_used"] += TOKENS_PER_STEP
                    a["last_run_tick"] = tick
                    a["age"] = 0
                    if policy == SchedulerPolicy.MLFQ:
                        a["queue_level"] = min(2, a["queue_level"] + 1)
                    if a["step"] >= a["total"]:
                        a["finish_tick"] = tick
                else:
                    a["age"] += 1
                    a["total_wait_ticks"] += 1
                    if a["age"] > a["max_wait_ticks"]:
                        a["max_wait_ticks"] = a["age"]

        avg_wait = sum(a["total_wait_ticks"] for a in agents) / len(agents)
        max_wait = max(a["max_wait_ticks"] for a in agents)
        avg_turnaround = sum(a["finish_tick"] for a in agents) / len(agents)
        avg_overhead_us = (total_overhead_ms / max(1, tick)) * 1000.0
        results.append(
            {
                "policy": policy.value,
                "makespan_ticks": tick,
                "avg_wait_ticks": round(avg_wait, 2),
                "max_wait_ticks": max_wait,
                "avg_turnaround_ticks": round(avg_turnaround, 2),
                "avg_overhead_us": round(avg_overhead_us, 2),
                "starvation_risk": "High" if max_wait >= 12 else ("Medium" if max_wait >= 6 else "Low"),
            }
        )
    return results

