"""Observation-only reader of APK v2 installed package metadata.

This reader never opens installed files, executes APK, or verifies a licence.
Its output is a declaration inventory, not security qualification or file custody.
"""
from dataclasses import dataclass
import base64
import binascii
import re

MAX_DATABASE_BYTES = 8 * 1024 * 1024
_IDENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~:-]*\Z")
_VIRTUAL_NAME = re.compile(r"\.[A-Za-z0-9][A-Za-z0-9_.+~:-]*\Z")


class InventoryError(ValueError):
    """The input does not establish a complete supported declaration inventory."""


@dataclass(frozen=True)
class PackageDeclaration:
    name: str
    version: str
    architecture: str
    # Optional declared label; may be absent (empty) and is metadata, never
    # license proof.
    declared_license: str
    paths: tuple[str, ...]
    file_checksums: tuple[tuple[str, str, str], ...] = ()
    is_virtual: bool = False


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

    File checksums are parsed as declarations; they never establish custody alone.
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
        checksums, current_path, flags_seen, sha256_160 = {}, None, False, False
        installed_size = None
        for line in block.split("\n"):
            if not line:
                continue
            if len(line) < 2 or line[1] != ":" or not line[0].isascii() or not line[0].isalpha():
                raise InventoryError("Malformed APK declaration field")
            key, value = line[0], line[2:]
            if key in {"P", "V", "A", "L"}:
                if key in fields or (not value and key != "L") or value != value.strip():
                    raise InventoryError("Missing or duplicate APK declaration metadata")
                fields[key] = value
            elif key == "I":
                if installed_size is not None or not value.isascii() or not value.isdigit() or len(value) > 20:
                    raise InventoryError("Invalid APK installed size")
                installed_size = int(value)
            elif key == "f":
                # APK v3 writes S in the installed text DB to indicate the
                # historical 20-byte checksum represents SHA256-160. f/s/x
                # remain broken-state markers; unknown/duplicate flags fail closed.
                if flags_seen or paths or value not in {"", "S"}:
                    raise InventoryError("APK declares a broken or unsupported package record")
                flags_seen, sha256_160 = True, value == "S"
            elif key == "F":
                directory = _relative_path(value, root=True)
                current_path = None
            elif key == "R":
                if directory is None:
                    raise InventoryError("APK file declaration before directory")
                name = _relative_path(value, leaf=True)
                path = f"{directory}/{name}" if directory else name
                if path in unique_paths:
                    raise InventoryError("Repeated APK file declaration")
                unique_paths.add(path)
                paths.append(path)
                current_path = path
            elif key == "Z":
                if current_path is None or current_path in checksums:
                    raise InventoryError("APK checksum lacks a unique file declaration")
                if value[:2] not in {"Q1", "Q2", "X1", "X2"}:
                    raise InventoryError("Unsupported APK file checksum encoding")
                try:
                    digest = (base64.b64decode(value[2:], validate=True)
                              if value[0] == "Q" else bytes.fromhex(value[2:]))
                except (ValueError, binascii.Error) as exc:
                    raise InventoryError("Malformed APK file checksum") from exc
                expected = 20 if value[1] == "1" else 32
                canonical = (base64.b64encode(digest).decode() if value[0] == "Q" else digest.hex())
                encoded = value[2:].lower() if value[0] == "X" else value[2:]
                if len(digest) != expected or canonical != encoded:
                    raise InventoryError("Malformed APK file checksum length or encoding")
                algorithm = ("sha256-160" if sha256_160 else "sha1") if expected == 20 else "sha256"
                checksums[current_path] = (algorithm, digest.hex())
        if not block.strip("\n"):
            continue
        if set(fields) != {"P", "V", "A", "L"} or not all(_IDENTITY.fullmatch(fields[key]) for key in ("V", "A")):
            raise InventoryError("Invalid or incomplete APK package identity")
        # apk add --virtual records a dot-prefixed zero-size noarch dependency
        # group. The empty L declaration is real metadata, never a license proof.
        virtual = (bool(_VIRTUAL_NAME.fullmatch(fields["P"])) and fields["A"] == "noarch"
                   and installed_size == 0 and directory is None and not paths)
        if not (virtual or (_IDENTITY.fullmatch(fields["P"]) and fields["L"])):
            raise InventoryError("Invalid or incomplete APK package identity")
        identity = (fields["P"], fields["V"], fields["A"])
        if identity in seen:
            raise InventoryError("Repeated APK package identity")
        seen.add(identity)
        rows.append(PackageDeclaration(*identity, fields["L"], tuple(paths),
                                       tuple((path, *checksums[path]) for path in paths if path in checksums),
                                       virtual))
    if not rows:
        raise InventoryError("APK declaration database has no records")
    return tuple(rows)
