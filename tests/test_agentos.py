"""Core AgentOS runtime tests: scenario, crash recovery, scheduling, deadlocks, and TimeMachine."""
from __future__ import annotations

import pathlib
import tempfile
import time

import pytest

from agentos.engine import Runtime
from agentos.models import AgentState, SchedulerPolicy
from agentos.scheduler import WaitForGraph, rank_agents


@pytest.fixture()
def rt():
    with tempfile.TemporaryDirectory() as tmp:
        runtime = Runtime(pathlib.Path(tmp) / "test.db", delay=0.02, model="")
        yield runtime
        runtime.shutdown()


def wait_until(rt: Runtime, predicate, timeout: float = 20.0) -> None:
    end = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < end, f"Timed out. States: {[a['state'] for a in rt.s['agents']]}"
        rt.tick()
        running = [a for a in rt.s["agents"] if a["state"] == AgentState.RUNNING.value]
        assert len(running) <= 3
        time.sleep(0.02)


def test_five_agent_scenario_with_faults(rt: Runtime) -> None:
    for a in rt.s["agents"]:
        a["total"] = 6
    wait_until(
        rt,
        lambda: all(
            a["state"] in (AgentState.COMPLETED.value, AgentState.SUSPENDED.value, AgentState.BLOCKED.value)
            for a in rt.s["agents"]
        ),
    )
    states = [a["state"] for a in rt.s["agents"]]
    assert states[:3] == [AgentState.COMPLETED.value] * 3
    assert states[3] == AgentState.SUSPENDED.value  # Reminder Writer hits 640 token budget
    assert states[4] == AgentState.BLOCKED.value    # Privacy Monitor denied export_customers

    events, total = rt.db.get_events(limit=200)
    assert total >= len(events)
    kinds = {e["kind"] for e in events}
    assert {"Crash", "Recovered", "Budget", "Denied", "Checkpoint"}.issubset(kinds)
    assert not any(e.get("request", {}).get("tool") == "export_customers" for e in events)
    assert rt.db.verify_audit_chain()["valid"] is True


def test_supervisor_restart_recovery() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        db_path = pathlib.Path(tmp) / "restart.db"
        rt = Runtime(db_path, delay=0.02, model="")
        wait_until(rt, lambda: rt.s["agents"][0]["step"] >= 1)
        step = rt.s["agents"][0]["step"]
        rt.shutdown()

        rt2 = Runtime(db_path, delay=0.02, model="")
        try:
            assert rt2.s["agents"][0]["step"] == step
            assert rt2.s["agents"][0]["state"] == AgentState.READY.value
            wait_until(rt2, lambda: rt2.s["agents"][0]["step"] > step)
        finally:
            rt2.shutdown()


def test_all_scheduling_policies_rank_cleanly() -> None:
    now = time.time()
    sample = [
        {"id": 1, "priority": 1, "age": 0, "enqueued_seq": 1, "last_run_tick": 5, "role_tool": "search_web", "queue_level": 2, "token_budget": 1000, "tokens_used": 900, "deadline_ts": now + 600},
        {"id": 2, "priority": 3, "age": 2, "enqueued_seq": 2, "last_run_tick": 1, "role_tool": "inspect", "queue_level": 0, "token_budget": 1000, "tokens_used": 100, "deadline_ts": now + 30},
        {"id": 3, "priority": 2, "age": 10, "enqueued_seq": 3, "last_run_tick": 3, "role_tool": "extract", "queue_level": 1, "token_budget": 1000, "tokens_used": 500, "deadline_ts": now + 120},
    ]
    for policy in SchedulerPolicy:
        ordered, overhead_ms = rank_agents(sample, policy, now=now)
        assert len(ordered) == 3
        assert overhead_ms >= 0.0
    assert [a["id"] for a in rank_agents(sample, SchedulerPolicy.FCFS, now=now)[0]] == [1, 2, 3]
    assert [a["id"] for a in rank_agents(sample, SchedulerPolicy.RR, now=now)[0]] == [2, 3, 1]
    # Aging prevents starvation: agent 3 (age=10) overtakes agent 2 under aged SJF
    assert [a["id"] for a in rank_agents(sample, SchedulerPolicy.SJF, now=now)[0]][0] == 3
    # With equal age=0, raw SJF picks shortest task (agent 2: inspect=450ms)
    no_age = [{**a, "age": 0} for a in sample]
    assert [a["id"] for a in rank_agents(no_age, SchedulerPolicy.SJF, now=now)[0]][0] == 2


def test_deadlock_detection_and_resolution(rt: Runtime) -> None:
    res = rt.inject_fault("deadlock")
    assert res["resolved"] is not None
    assert rt.deadlocks_resolved == 1
    assert "cycle_desc" in res["resolved"]

    wfg = WaitForGraph()
    wfg.sync({1: {"r1"}, 2: {"r2"}}, {1: "r2", 2: "r1"})
    cycle = wfg.find_cycle()
    assert cycle is not None and len(cycle) == 2
    victim = wfg.pick_victim(cycle, {1: {"priority": 3, "step": 5}, 2: {"priority": 1, "step": 1}})
    assert victim == 2


def test_ambiguous_email_reconciliation_prevents_duplicates(rt: Runtime) -> None:
    res = rt.inject_fault("ambiguous_email")
    email_id = res["agent_id"]
    ambig = rt.timemachine.list_ambiguous()
    assert len(ambig) == 1
    op_key = ambig[0]["op_key"]

    rt.reconcile_op(op_key, "confirm_executed")
    assert rt.timemachine.duplicates_prevented == 1
    assert rt._agent_by_id(email_id)["step"] == 1
    assert rt.timemachine.list_ambiguous() == []


def test_timemachine_replay_and_fork(rt: Runtime) -> None:
    wait_until(rt, lambda: rt.s["agents"][0]["step"] >= 2)
    aid = rt.s["agents"][0]["id"]
    replay = rt.timemachine.replay_agent(aid)
    assert replay["deterministic"] is True
    assert replay["fresh_worker_calls"] == 0
    assert replay["api_tokens_spent"] == 0
    assert replay["api_tokens_saved"] >= 320

    forked = rt.fork_agent(aid, checkpoint_step=1, name="Branch B")
    assert forked["step"] == 1
    assert forked["forked_from"] == f"CP-{aid:02d}-001"


def test_emergency_stop_and_resume(rt: Runtime) -> None:
    rt.tick()
    result = rt.emergency_stop()
    assert result["emergency_stopped"] is True
    assert rt.jobs == {}
    rt.resume_system()
    assert rt.emergency_stopped is False


def test_start_five_and_targeted_break_fix_loop(rt: Runtime) -> None:
    agents = rt.start_five_agents()
    assert len(agents) == 5
    assert rt.policy == SchedulerPolicy.COST_AWARE

    # Target a specific agent with budget exhaustion, then fix it
    target_id = agents[0]["id"]
    rt.inject_fault("budget_exhaust", agent_id=target_id)
    assert rt._agent_by_id(target_id)["state"] == AgentState.SUSPENDED.value
    rt.agent_action("resume", target_id)
    assert rt._agent_by_id(target_id)["state"] == AgentState.READY.value

    # Target a specific agent with ambiguous_email, confirm it attaches to THAT agent, then reconcile
    target2_id = agents[1]["id"]
    res = rt.inject_fault("ambiguous_email", agent_id=target2_id)
    assert res["agent_id"] == target2_id
    assert rt._agent_by_id(target2_id)["state"] == AgentState.AWAITING_APPROVAL.value
    op_key = rt.timemachine.list_ambiguous()[0]["op_key"]
    rt.reconcile_op(op_key, "confirm_executed")
    assert rt._agent_by_id(target2_id)["state"] == AgentState.READY.value

    # Target a deadlock including agents[2] and force-recover whichever became Recovering
    dl = rt.inject_fault("deadlock", agent_id=agents[2]["id"])
    victim_id = dl["resolved"]["victim_id"]
    assert rt._agent_by_id(victim_id)["state"] == AgentState.RECOVERING.value
    rt.agent_action("recover", victim_id)
    assert rt._agent_by_id(victim_id)["state"] == AgentState.READY.value


def test_scheduler_policy_benchmark() -> None:
    from agentos.scheduler import benchmark_policies

    results = benchmark_policies(max_workers=3)
    assert len(results) == 6
    names = {r["policy"] for r in results}
    assert names == {p.value for p in SchedulerPolicy}
    for r in results:
        assert r["makespan_ticks"] > 0
        assert r["avg_wait_ticks"] >= 0
        assert r["avg_overhead_us"] >= 0
        assert r["starvation_risk"] in ("Low", "Medium", "High")


def test_timemachine_diff_agents(rt: Runtime) -> None:
    wait_until(rt, lambda: rt.s["agents"][0]["step"] >= 2)
    src = rt.s["agents"][0]
    fork = rt.fork_agent(src["id"], checkpoint_step=1, name="Diff Branch")
    # Save a diverging checkpoint at step 2 on the fork
    f_ref = rt._agent_by_id(fork["id"])
    f_ref["step"] = 2
    rt.timemachine.save_checkpoint(f_ref, request_obj={"step": 2}, response_obj={"diverged": True})
    rt.save()

    diff = rt.timemachine.diff_agents(src["id"], fork["id"])
    assert diff["summary"]["matched"] >= 1
    assert diff["summary"]["diverged"] >= 1


def test_guided_demo_populates_all_five_incidents(rt: Runtime) -> None:
    res = rt.run_guided_demo()
    assert res["ok"] is True
    assert len(res["agents"]) == 5
    states = {a["state"] for a in res["agents"]}
    assert {
        AgentState.RECOVERING.value,
        AgentState.SUSPENDED.value,
        AgentState.BLOCKED.value,
        AgentState.AWAITING_APPROVAL.value,
    }.issubset(states)
    assert rt.deadlocks_resolved >= 1
    assert len(rt.timemachine.list_ambiguous()) == 1
