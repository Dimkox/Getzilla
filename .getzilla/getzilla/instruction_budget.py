"""Project instruction policy; these byte limits do not describe client truncation."""
from __future__ import annotations

PROJECT_INSTRUCTION_BYTES = 32768
INSTRUCTION_HEADROOM_BYTES = 1024
AGENTS_MAX_BYTES = PROJECT_INSTRUCTION_BYTES - INSTRUCTION_HEADROOM_BYTES


def validate_agents_budget(content: bytes) -> None:
    """Validate the complete planned AGENTS without changing any user bytes."""
    try:
        content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("AGENTS.md is not UTF-8: convert it first") from exc
    if len(content) > AGENTS_MAX_BYTES:
        raise ValueError(
            f"AGENTS.md exceeds the project instruction budget: {len(content)} bytes; "
            f"maximum {AGENTS_MAX_BYTES} bytes")
