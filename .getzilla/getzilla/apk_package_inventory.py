"""Observation-only reader of APK v2 installed package metadata.

This reader never opens installed files, executes APK, or verifies a licence.
Its output is a declaration inventory, not security qualification or file custody.
"""
from dataclasses import dataclass
import re

MAX_DATABASE_BYTES = 8 * 1024 * 1024
_IDENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~:-]*\Z")


class InventoryError(ValueError):
    """The input does not establish a complete supported declaration inventory."""


@dataclass(frozen=True)
class PackageDeclaration:
    name: str
    version: str
    architecture: str
    declared_license: str
    paths: tuple[str, ...]


def _relative_path(value: str, *, root=False, leaf=False) -> str:
    if root and value == "":
        return value
    parts = value.split("/")
    if (not value or "\\" in value or any(part in {"", ".", ".."} for part in parts)
            or (leaf and len(parts) != 1)):
        raise InventoryError("Invalid relative APK declaration path")
    return value


def read_installed_packages(data: bytes) -> tuple[PackageDeclaration, ...]:
    """Read package identities and declared ownership from bounded v2 text.

    Other APK fields (including checksums) are not interpreted as evidence.
    Malformed identities, broken package records, and bad paths fail closed.
    """
    if not isinstance(data, bytes) or not data or len(data) > MAX_DATABASE_BYTES:
        raise InventoryError("APK declaration database missing or beyond bound")
    try:
        body = data.decode("utf-8")
    except UnicodeError as exc:
        raise InventoryError("APK declaration database is not UTF-8") from exc
    if any(ord(char) < 32 and char != "\n" or ord(char) == 127 for char in body):
        raise InventoryError("Unexpected control character in APK declarations")
    rows, seen = [], set()
    for block in body.split("\n\n"):
        fields, directory, paths, unique_paths = {}, None, [], set()
        for line in block.split("\n"):
            if not line:
                continue
            if len(line) < 2 or line[1] != ":" or not line[0].isascii() or not line[0].isalpha():
                raise InventoryError("Malformed APK declaration field")
            key, value = line[0], line[2:]
            if key in {"P", "V", "A", "L"}:
                if key in fields or not value.strip() or value != value.strip():
                    raise InventoryError("Missing or duplicate APK declaration metadata")
                fields[key] = value
            elif key == "f" and value:
                raise InventoryError("APK declares a broken package record")
            elif key == "F":
                directory = _relative_path(value, root=True)
            elif key == "R":
                if directory is None:
                    raise InventoryError("APK file declaration before directory")
                name = _relative_path(value, leaf=True)
                path = f"{directory}/{name}" if directory else name
                if path in unique_paths:
                    raise InventoryError("Repeated APK file declaration")
                unique_paths.add(path)
                paths.append(path)
        if not block.strip("\n"):
            continue
        if set(fields) != {"P", "V", "A", "L"} or not all(_IDENTITY.fullmatch(fields[key]) for key in ("P", "V", "A")):
            raise InventoryError("Invalid or incomplete APK package identity")
        identity = (fields["P"], fields["V"], fields["A"])
        if identity in seen:
            raise InventoryError("Repeated APK package identity")
        seen.add(identity)
        rows.append(PackageDeclaration(*identity, fields["L"], tuple(paths)))
    if not rows:
        raise InventoryError("APK declaration database has no records")
    return tuple(rows)
