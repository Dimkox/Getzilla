"""Prepare an inert exact-grant draft by resolving the trusted current parent."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Callable

# Compatibility: callers keep the same types and validation functions.
from .operational_policy_facts import (  # noqa: F401
    OperationalRuleV2, OperationalPolicyV2, OperationalContextV2, OperationalGrantV2,
    _identifier, _time, _exact, _canonical, derive_operational_grant,
)


@dataclass(frozen=True)
class OperationalAuthority:
    """The host binds the parent resolver; the caller names only policy and operation."""

    current_parent: Callable[[str], OperationalPolicyV2 | None]

    def derive_grant(self, policy_id: str, context: OperationalContextV2, *, now: datetime) -> OperationalGrantV2:
        """Read current custody before deriving, without publishing an effective grant."""
        if type(context) is not OperationalContextV2:
            raise ValueError("invalid operational context")
        policy = self.current_parent(_identifier(policy_id, "policy_id"))
        return derive_operational_grant(policy_id, context, policy, now=now)
