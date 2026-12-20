# AgentOS — A Fault-Tolerant Operating System for Autonomous AI Agents

A modular, security-hardened local runtime and live Control Center combining four core subsystems:

- **AgentOS Core** (`agentos/engine.py`, `agentos/scheduler.py`) — Pluggable scheduling (`FCFS`, `RR`, `PRIORITY`, `SJF`, `MLFQ`, `COST_AWARE` using `heapq`), exclusive resource locking, Wait-For Graph deadlock cycle detection & victim preemption, and real `psutil` CPU/RAM accounting.
- **TimeMachine** (`agentos/timemachine.py`, `agentos/db.py`) — Atomic SQLite (WAL) checkpoints, deterministic step-by-step replay (zero fresh worker spawns / zero API tokens), checkpoint branching/forking, idempotency key ledger, and an ambiguous side-effect reconciliation queue.
- **MemoryOS** (`agentos/memory.py`) — 5-tier memory hierarchy (`working`, `short_term`, `long_term`, `shared`, `persistent`), SQLite **FTS5** full-text search with BM25 ranking, switchable `LRU`/`LFU` eviction, TTL expiration, extractive summarization/compression, and ACL-scoped shared memory.
- **DataShield** (`agentos/security.py`, `agentos/server.py`) — Least-privilege RBAC matrix, hard-denied tools (`delete_database`, `access_credentials`), human-in-the-loop approval queue for sensitive operations (`send_email`, `update_payment`), PII/secret masking, heuristic prompt-injection risk detection, sliding-window rate limits, emergency kill switch, per-session auth token, strict HTTP security headers, and a SHA-256 hash-chained audit log.

## Quick start

Requires Python 3.10+ (tested on 3.11.9) and packages in `requirements.txt`:

```powershell
python -m pip install -r requirements.txt
python -P run.py
```

On Windows you can also double-click `Start.bat`. The terminal prints a **bootstrap URL** containing a random per-startup session token:

```
http://127.0.0.1:8765/auth?token=<session-token>
```

Opening it sets an `HttpOnly; SameSite=Strict` session cookie and redirects to the Control Center.

### Optional local Ollama model

To test live model responses with an already running Ollama server on `127.0.0.1:11434`:

```powershell
$env:AGENTOS_MODEL="your-installed-model"
python -P run.py
```

`worker.py` separates `system` and `DATA` blocks, caps output at 300 chars, validates response schema, and disables HTTP redirects to block SSRF pivots. The default 5-agent scenario stays completely offline and deterministic.

## Control Center pages (9)

1. **Overview** — KPIs (Active Agents, CPU %, RAM MB, Tokens/Cost, Security Alerts, Deadlocks Resolved), sparklines, fleet table, recent events.
2. **Agent Manager** — Create agents with custom role/priority/budget/RAM limit/deadline, pause/resume/kill/stop, inspect full Agent Control Block (ACB).
3. **Scheduler** — Switch scheduling policies live, view queue ages & locks, live Wait-For Graph SVG, inject deadlocks, inspect cycle resolutions.
4. **Memory Explorer** — FTS5 search across 5 tiers, switch `LRU`/`LFU`, write test entries (demonstrating PII masking), compress short-term memory.
5. **TimeMachine** — Deterministic replay scrubber (0 tokens), **Fork Agent** from any checkpoint, and **Reconciliation Queue** for ambiguous side effects.
6. **Security Center** — RBAC permission matrix, human approval queue, prompt-injection scanner & PII masker, audit hash-chain integrity verifier.
7. **Resource Monitor** — Live `psutil` CPU/RAM gauges and per-agent PID, CPU, RSS, token budget, and USD cost accounting.
8. **Failure Simulator** — One-click fault injection (crash, API disconnect/backoff, deadlock cycle, budget exhaustion, unauthorized export, prompt injection, ambiguous email crash, memory pressure) plus a measured **Benchmark Report** exportable as JSON.
9. **Audit Logs** — Paginated, filterable SHA-256 hash-chained event ledger with integrity verification and JSON export.

## Architecture & Project Structure

```
AgentOS/
├── run.py                  # Launcher (Uvicorn on 127.0.0.1:8765 + scheduler loop)
├── worker.py               # Isolated subprocess worker (-I mode, env allowlist)
├── Start.bat               # Windows launcher (python -P run.py)
├── requirements.txt
├── agentos/
│   ├── models.py           # Strict Pydantic schemas, RBAC matrix, enums, JSON depth guard
│   ├── db.py               # SQLite WAL, hash-chained events, checkpoints, idempotency, FTS5
│   ├── scheduler.py        # 6 heapq schedulers + Wait-For Graph DFS cycle detector
│   ├── memory.py           # MemoryOS 5-tier hierarchy, LRU/LFU, TTL, FTS5, summarization
│   ├── security.py         # DataShield RBAC, masking, injection detector, approvals, rate limit
│   ├── timemachine.py      # Checkpoints, deterministic replay, idempotency, reconciliation
│   ├── engine.py           # Core runtime, isolated worker pool, psutil metrics, benchmarks
│   └── server.py           # FastAPI + WebSocket server + strict CSP/auth middleware
├── static/
│   ├── index.html          # Zero inline scripts/handlers shell
│   ├── styles.css          # Dark-mode control-center theme
│   └── app.js              # Safe DOM builder UI (no innerHTML)
└── tests/
    ├── test_agentos.py     # Runtime, faults, scheduling, deadlocks, replay, fork, reconciliation
    ├── test_subsystems.py  # MemoryOS & DataShield unit tests
    └── test_security.py    # Auth, CSRF, headers, strict JSON, worker env isolation, XSS guard
```

## Security Model & Honest Scope

What is enforced:
- Per-startup cryptographic session token (`secrets.token_urlsafe(32)`) stored in `HttpOnly; SameSite=Strict` cookie (also accepted via `X-AgentOS-Token` or `Authorization: Bearer`).
- Strict `Host` allowlist (`127.0.0.1:8765`, `localhost:8765`), `Origin` verification, `Content-Type: application/json` enforcement, 16 KB body limit, JSON nesting depth cap (16), and Pydantic `StrictInt`/`StrictBool` validation.
- Security headers on every response: `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `Server: AgentOS`, and strict CSP (`default-src 'self'; frame-ancestors 'none'` — no `unsafe-inline`).
- Zero `innerHTML`, zero inline JS/event handlers in the frontend.
- Workers run with `python -I` (isolated mode), a minimal environment allowlist (secrets/API keys stripped), captured `stderr`, 64 KB stdout cap, and 25s timeout.
- SQLite audit log uses a SHA-256 hash chain (`verify_audit_chain()`).

Current prototype limitations (honestly noted):
- Loopback single-user HTTP prototype (no TLS, no multi-user accounts, no OS container/seccomp/Job Object sandbox yet — Docker/sandboxed runners are the recommended next step for untrusted agent code).
- Prompt-injection detection uses deterministic heuristics rather than a classifier model.
- Use synthetic data only; `agentos.db` stores unencrypted local SQLite history (with PII masking applied to logs and memories).

## Running Tests

```powershell
python -m pytest -v
```

