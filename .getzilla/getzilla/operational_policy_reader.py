"""Read the current operator-owned policy observation without authoring grants."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from .operational_policy_facts import OperationalPolicyV2, OperationalRuleV2
from .package_status import read_package_file
from .spec import _pairs_object, _reject_constant

_OPERATOR_ROOT = Path("/etc")
_OPERATOR_FILE = "getzilla/operational-policy.json"


def current_policy(policy_id: str) -> OperationalPolicyV2 | None:
    """Open one fresh policy and revocation observation from the operator."""
    try:
        if _OPERATOR_ROOT.lstat().st_uid != 0:
            raise ValueError("operator root is not root-owned")
        raw = json.loads(
            read_package_file(_OPERATOR_ROOT, _OPERATOR_FILE, limit=65_536,
                              single_link=True, public_source=True),
            object_pairs_hook=_pairs_object, parse_constant=_reject_constant,
        )
        if (type(raw) is not dict or set(raw) != {"policy", "revoked"}
                or type(raw["revoked"]) is not bool or type(raw["policy"]) is not dict
                or type(raw["policy"].get("rules")) is not list):
            raise ValueError("invalid operator snapshot")
        if raw["revoked"]:
            return None
        policy = dict(raw["policy"])
        policy["rules"] = tuple(OperationalRuleV2(**rule) for rule in policy["rules"])
        policy["expires_at"] = datetime.fromisoformat(policy["expires_at"])
        parent = OperationalPolicyV2(**policy)
        return parent if parent.policy_id == policy_id else None
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError, AttributeError) as exc:
        raise ValueError("current operator policy is unavailable") from exc
