"""Bounded SQLite evidence for the first application target; never restores a live DB file."""
import hashlib
import os
import sqlite3
import stat
import time
from pathlib import Path

from .landing_publication_contracts import (
    PublicationError,
    canonical,
    digest,
    member_path,
    require_digest,
)

_MAX_BYTES = 64 * 1024 * 1024


class SQLiteApplicationGuard:
    """Independent read-only evidence and durable backup of a single operator-selected SQLite DB."""

    def __init__(self, database='state.db'):
        if len(member_path(database)) != 1 or not database.endswith('.db'):
            raise PublicationError('application_database_profile')
        self.database = database
        self.profile_digest = digest('application-sqlite-guard', {'database': database})

    @staticmethod
    def _checked(path):
        info = path.lstat()
        if (path.resolve(strict=True) != path or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o022
                or not 0 < info.st_size <= _MAX_BYTES):
            raise PublicationError('application_database_custody')
        return info.st_dev, info.st_ino

    @classmethod
    def _connect(cls, path):
        cls._checked(path)
        connection = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=5)
        connection.execute('PRAGMA trusted_schema=OFF')
        connection.execute('PRAGMA query_only=ON')
        return connection

    @classmethod
    def _observe(cls, path):
        identity = cls._checked(path)
        connection = cls._connect(path)
        try:
            connection.execute('BEGIN')
            pages = connection.execute('PRAGMA page_count').fetchone()[0]
            page_size = connection.execute('PRAGMA page_size').fetchone()[0]
            if pages * page_size > _MAX_BYTES:
                raise PublicationError('application_database_limit')
            schema = connection.execute("SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name").fetchall()
            if (len(schema) > 1024 or any(row[0] == 'table' and 'VIRTUAL TABLE' in (row[3] or '').upper() for row in schema)):
                raise PublicationError('application_database_schema')
            schema_digest = hashlib.sha256(canonical({'schema': schema, 'user_version': connection.execute('PRAGMA user_version').fetchone()[0]})).hexdigest()
            output = hashlib.sha256()
            total = 0
            for line in connection.iterdump():
                raw = line.encode('utf-8') + b'\n'
                total += len(raw)
                if total > _MAX_BYTES:
                    raise PublicationError('application_database_limit')
                output.update(raw)
            if cls._checked(path) != identity:
                raise PublicationError('application_database_replaced')
            return {'schema_digest': schema_digest, 'data_digest': output.hexdigest()}
        except sqlite3.Error as exc:
            raise PublicationError('application_database_observation') from exc
        finally:
            connection.close()

    def observe(self, root):
        return self._observe(Path(root) / 'data' / self.database)

    def _backup_path(self, root, operation_key):
        parent = Path(root) / 'state' / 'recovery-backups'
        parent.mkdir(mode=0o700, exist_ok=True)
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700 or parent.resolve() != parent):
            raise PublicationError('application_backup_custody')
        return parent / (digest('application-backup-key', {'request': operation_key, 'profile': self.profile_digest})+'.sqlite')

    def capture(self, root, operation_key):
        source = Path(root) / 'data' / self.database
        destination = self._backup_path(root, operation_key)
        if not os.path.lexists(destination):
            fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.close(fd)
            original = self._connect(source)
            copy = sqlite3.connect(destination)
            try:
                deadline = time.monotonic() + 15

                def progress(*_):
                    if time.monotonic() >= deadline:
                        raise PublicationError('application_backup_timeout')

                original.backup(copy, pages=128, progress=progress, sleep=0.01)
                if copy.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
                    raise PublicationError('application_backup_integrity')
            finally:
                copy.close()
                original.close()
            fd = os.open(destination, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        return self._evidence(destination)

    def _evidence(self, destination):
        result = self._observe(destination)
        result['backup_digest'] = hashlib.sha256(destination.read_bytes()).hexdigest()
        return result

    def verify_backup(self, root, operation_key, expected):
        if not isinstance(expected, dict) or set(expected) != {'schema_digest', 'data_digest', 'backup_digest'}:
            return False
        for value in expected.values():
            require_digest(value)
        return self._evidence(self._backup_path(root, operation_key)) == expected
