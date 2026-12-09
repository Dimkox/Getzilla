"""Selector for immutable Actions artifacts within one workflow run."""
from pathlib import Path
import re


def select_artifact(artifacts: Path, label: str, run_id: str, current_attempt: str) -> tuple[Path, str]:
    identity = r'[1-9][0-9]{0,19}'
    if not re.fullmatch(identity, run_id) or not re.fullmatch(identity, current_attempt):
        raise ValueError('invalid Actions run or attempt')
    prefix = f'{label}-{run_id}-'
    if artifacts.is_symlink() or not artifacts.is_dir():
        raise ValueError("invalid Actions artifact root")
    by_attempt = {}
    for index, entry in enumerate(artifacts.iterdir()):
        if index >= 2048:
            raise ValueError("Actions artifact inventory exceeds limit")
        if not entry.name.startswith(prefix):
            continue
        attempt = entry.name.removeprefix(prefix)
        if not re.fullmatch(identity, attempt):
            raise ValueError(f'{label}: malformed artifact attempt')
        number = int(attempt)
        if number > int(current_attempt) or entry.is_symlink() or not entry.is_dir():
            raise ValueError(f'{label}: artifact custody or attempt mismatch')
        by_attempt[number] = entry
    if not by_attempt:
        raise ValueError(f'{label}: required artifact missing')
    newest = max(by_attempt)
    return by_attempt[newest], str(newest)
