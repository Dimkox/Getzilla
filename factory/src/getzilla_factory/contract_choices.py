"""Small predicates for closed string vocabularies in data contracts."""

from collections.abc import Set
from typing import TypeGuard


def is_string_choice(value: object, choices: Set[str]) -> TypeGuard[str]:
    """Accept an allowed string without letting invalid values escape as TypeError."""
    if not isinstance(value, str):
        return False
    try:
        return value in choices
    except TypeError:
        return False
