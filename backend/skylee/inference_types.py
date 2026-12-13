"""Transport-independent inference accounting state."""
from __future__ import annotations
from dataclasses import dataclass, field

@dataclass
class Run:
    provider: str | None = None
    model: str | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    cost: float | None = None
    ttft_ms: int | None = None
    attempts: list[dict] = field(default_factory=list)
    qualifications: dict = field(default_factory=dict)
    pinned_provider: str | None = None
    max_estimated_usd: float | None = None
    finish_reason: str | None = None
    provider_finish_reason: str | None = None

