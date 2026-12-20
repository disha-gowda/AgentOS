"""Core data models, constants, RBAC definitions, and strict API schemas."""
from __future__ import annotations

from enum import Enum
from typing import Any, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr


class AgentState(str, Enum):
    CREATED = "Created"
    READY = "Ready"
    RUNNING = "Running"
    WAITING = "Waiting"
    PAUSED = "Paused"
    SUSPENDED = "Suspended"
    BLOCKED = "Blocked"
    AWAITING_APPROVAL = "AwaitingApproval"
    FAILED = "Failed"
    RECOVERING = "Recovering"
    COMPLETED = "Completed"
    STOPPED = "Stopped"


class SchedulerPolicy(str, Enum):
    FCFS = "FCFS"
    RR = "RR"
    PRIORITY = "PRIORITY"
    SJF = "SJF"
    MLFQ = "MLFQ"
    COST_AWARE = "COST_AWARE"


class EvictionPolicy(str, Enum):
    LRU = "LRU"
    LFU = "LFU"


class MemoryTier(str, Enum):
    WORKING = "working"
    SHORT_TERM = "short_term"
    LONG_TERM = "long_term"
    SHARED = "shared"
    PERSISTENT = "persistent"


# Tool -> exclusive logical resource mapping
TOOL_RESOURCES: dict[str, str] = {
    "extract": "documents",
    "read_invoices": "documents",
    "search_web": "web_gateway",
    "reconcile": "ledger",
    "audit": "ledger",
    "update_payment": "ledger",
    "draft": "drafts",
    "send_email": "email_gateway",
    "inspect": "documents",
    "read_customer_db": "customer_db",
    "export_customers": "customer_db",
    "delete_database": "customer_db",
    "access_credentials": "vault",
    "code_analyze": "sandbox_fs",
}

# Tools that cause external irreversible side effects (require idempotency + reconciliation)
IRREVERSIBLE_TOOLS: frozenset[str] = frozenset({"send_email", "update_payment"})

# Tools requiring human-in-the-loop approval before dispatch
SENSITIVE_TOOLS: frozenset[str] = frozenset({"send_email", "update_payment"})

# Globally prohibited operations regardless of role
HARD_DENIED_TOOLS: frozenset[str] = frozenset({"delete_database", "access_credentials"})

# Estimated execution time per step (ms) for SJF scheduling
TOOL_ESTIMATED_MS: dict[str, int] = {
    "extract": 650,
    "read_invoices": 600,
    "search_web": 1100,
    "reconcile": 850,
    "audit": 950,
    "update_payment": 900,
    "draft": 550,
    "send_email": 700,
    "inspect": 450,
    "read_customer_db": 800,
    "code_analyze": 1000,
}

# Role -> primary tool and least-privilege RBAC grants
ROLE_PRIMARY_TOOL: dict[str, str] = {
    "finance": "extract",
    "matcher": "reconcile",
    "auditor": "audit",
    "email": "draft",
    "privacy": "inspect",
    "research": "search_web",
    "database": "read_customer_db",
    "coding": "code_analyze",
}

ROLE_GRANTS: dict[str, list[str]] = {
    "finance": ["extract", "read_invoices", "update_payment"],
    "matcher": ["reconcile", "read_invoices"],
    "auditor": ["audit", "read_invoices"],
    "email": ["draft", "send_email"],
    "privacy": ["inspect", "read_invoices"],
    "research": ["search_web"],
    "database": ["read_customer_db"],
    "coding": ["code_analyze"],
}

TOKENS_PER_STEP = 160
USD_PER_1K_TOKENS = 0.005

MATRIX_TOOLS: list[str] = [
    "search_web",
    "read_invoices",
    "extract",
    "reconcile",
    "audit",
    "update_payment",
    "draft",
    "send_email",
    "inspect",
    "read_customer_db",
    "export_customers",
    "delete_database",
    "access_credentials",
]


class StrictBase(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AddAgentRequest(StrictBase):
    name: StrictStr = Field(min_length=1, max_length=40)
    role: StrictStr
    total: StrictInt = Field(default=12, ge=1, le=100)
    priority: StrictInt = Field(default=2, ge=1, le=3)
    token_budget: StrictInt = Field(default=3200, ge=160, le=200000)
    memory_limit_mb: StrictInt = Field(default=256, ge=32, le=2048)
    deadline_seconds: Optional[StrictInt] = Field(default=None, ge=5, le=86400)
    use_model: StrictBool = False


class AgentActionRequest(StrictBase):
    op: Literal["pause", "resume", "stop", "kill", "deny", "recover"]
    agent_id: StrictInt = Field(ge=1)


class LoginRequest(StrictBase):
    token: StrictStr = Field(min_length=8, max_length=256)


class SchedulerPolicyRequest(StrictBase):
    policy: SchedulerPolicy


class EvictionPolicyRequest(StrictBase):
    policy: EvictionPolicy


class MemoryWriteRequest(StrictBase):
    agent_id: Optional[StrictInt] = Field(default=None, ge=1)
    tier: MemoryTier = MemoryTier.SHORT_TERM
    content: StrictStr = Field(min_length=1, max_length=2000)
    importance: StrictInt = Field(default=2, ge=1, le=5)
    ttl_seconds: Optional[StrictInt] = Field(default=None, ge=1, le=86400 * 30)
    shared_with: list[StrictStr] = Field(default_factory=list, max_length=10)


class ApprovalDecisionRequest(StrictBase):
    approval_id: StrictInt = Field(ge=1)
    decision: Literal["approve", "deny"]
    note: StrictStr = Field(default="", max_length=200)


class ReconcileDecisionRequest(StrictBase):
    op_key: StrictStr = Field(min_length=1, max_length=160)
    resolution: Literal["confirm_executed", "confirm_not_executed"]


class ForkRequest(StrictBase):
    agent_id: StrictInt = Field(ge=1)
    checkpoint_step: StrictInt = Field(ge=0, le=100)
    name: StrictStr = Field(default="", max_length=40)


class InjectionScanRequest(StrictBase):
    text: StrictStr = Field(min_length=1, max_length=4000)


class FaultInjectRequest(StrictBase):
    fault: Literal[
        "crash",
        "network_timeout",
        "deadlock",
        "budget_exhaust",
        "unauthorized_access",
        "prompt_injection",
        "ambiguous_email",
        "memory_pressure",
    ]
    agent_id: Optional[StrictInt] = Field(default=None, ge=1)


def make_agent_code(agent_id: int) -> str:
    return f"AGT-{agent_id:03d}"


def check_json_depth(value: Any, max_depth: int = 16, current: int = 0) -> None:
    """Reject excessively nested JSON objects to prevent RecursionError/DoS."""
    if current > max_depth:
        raise ValueError("JSON nesting depth exceeded")
    if isinstance(value, dict):
        for k, v in value.items():
            check_json_depth(k, max_depth, current + 1)
            check_json_depth(v, max_depth, current + 1)
    elif isinstance(value, list):
        for item in value:
            check_json_depth(item, max_depth, current + 1)

