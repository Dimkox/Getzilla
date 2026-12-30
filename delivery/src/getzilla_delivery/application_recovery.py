"""Bounded SQLite evidence for the first application target; never restores a live DB file."""
import ctypes
import errno
import hashlib
import os
import sqlite3
import stat
import struct
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from .landing_publication_contracts import (
    PublicationError,
    canonical,
    digest,
    member_path,
    require_digest,
)

_MAX_BYTES = 64 * 1024 * 1024
_MAX_SCHEMA = 1024


def _ordered_rows(connection, name, column_count, without_rowid):
    # Only the delimited identifier comes from the DB. Never execute schema SQL.
    table = '"' + name.replace('"', '""') + '"'
    columns = connection.execute(f'PRAGMA main.table_xinfo({table})').fetchall()
    if not columns or len(columns) != column_count or any(column[6] for column in columns):
        # Do not evaluate generated expressions or omit hidden columns.
        raise PublicationError('application_database_schema')
    if without_rowid:
        # The complete primary key is already part of *. Use trusted ordinals.
        keys = [f'{index} COLLATE BINARY' for index, col in enumerate(columns, 1) if col[5]]
        if not keys:
            raise PublicationError('application_database_schema')
        projection, order = '*', ','.join(keys)
    else:
        names = {column[1].lower() for column in columns}
        alias = next((key for key in ('rowid', '_rowid_', 'oid') if key not in names), None)
        if alias is None:
            raise PublicationError('application_database_schema')
        projection, order = alias + ', *', '1'
    # The table name is a delimited identifier; the projection and order are fixed lists or ordinals.
    return connection.execute(f'SELECT {projection} FROM main.{table} ORDER BY {order}')  # nosec B608


def _data_digest(connection, schema_bytes):
    # SQL literals truncate TEXT at NUL and do not capture implicit row IDs.
    output = hashlib.sha256(b'application-sqlite-rows-v1\x00')
    remaining = _MAX_BYTES

    def frame(tag, payload=b''):
        nonlocal remaining
        remaining -= 5 + len(payload)
        if remaining < 0:
            raise PublicationError('application_database_limit')
        output.update(tag + struct.pack('>I', len(payload)))
        output.update(payload)

    frame(b'S', schema_bytes)
    tables = connection.execute('PRAGMA main.table_list').fetchmany(_MAX_SCHEMA + 2)
    if not tables or len(tables) > _MAX_SCHEMA + 1:
        raise PublicationError('application_database_schema')
    for _, name, kind, count, without_rowid, *_ in sorted(tables):
        if name == 'sqlite_schema' or kind == 'view':
            continue
        if kind != 'table':
            raise PublicationError('application_database_schema')
        frame(b'T', name.encode('utf-8'))
        for row in _ordered_rows(connection, name, count, without_rowid):
            frame(b'R')
            for value in row:
                if value is None:
                    frame(b'n')
                elif isinstance(value, int):
                    frame(b'i', struct.pack('>q', value))
                elif isinstance(value, float):
                    frame(b'f', struct.pack('>d', value))
                elif isinstance(value, str):
                    frame(b't', value.encode('utf-8'))
                elif isinstance(value, bytes):
                    frame(b'b', value)
                else:
                    raise PublicationError('application_database_observation')
    return output.hexdigest()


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

    @staticmethod
    def _stamp(info):
        return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns,info.st_mode,info.st_nlink)

    @classmethod
    @contextmanager
    def _private_snapshot(cls,path):
        """Never let SQLite open a path writable by the application.

        Copy a stable bounded DB+sidecar cut via descriptor-relative nofollow
        opens into host-private storage. Concurrent changes refuse evidence;
        SQLite can rebuild its own SHM only inside this separate directory.
        """
        suffixes=('', '-wal','-shm','-journal')
        parent=path.parent
        if path.resolve(strict=True)!=path or parent.resolve(strict=True)!=parent:
            raise PublicationError('application_database_custody')
        directory=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            parent_info=os.fstat(directory)
            if parent_info.st_uid!=os.geteuid() or parent_info.st_mode&0o022:
                raise PublicationError('application_database_custody')
            def inventory():
                values={}
                total=0
                for suffix in suffixes:
                    name=path.name+suffix
                    try:
                        info=os.stat(name,dir_fd=directory,follow_symlinks=False)
                    except FileNotFoundError:
                        if not suffix:
                            raise PublicationError('application_database_custody') from None
                        values[suffix]=None
                        continue
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_nlink!=1
                            or info.st_mode&0o022 or not 0<=info.st_size<=_MAX_BYTES or not suffix and info.st_size==0):
                        raise PublicationError('application_database_sidecar_custody')
                    total+=info.st_size
                    values[suffix]=cls._stamp(info)
                if total>_MAX_BYTES:
                    raise PublicationError('application_database_limit')
                return values
            expected=inventory()
            with tempfile.TemporaryDirectory(prefix='getzilla-db-cut-') as name:
                staged=Path(name)/path.name
                for suffix in suffixes:
                    identity=expected[suffix]
                    if identity is None or suffix=='-shm':
                        continue
                    descriptor=os.open(path.name+suffix,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
                    with os.fdopen(descriptor,'rb') as original, (staged.parent/(staged.name+suffix)).open('xb') as copy:
                        if cls._stamp(os.fstat(original.fileno()))!=identity:
                            raise PublicationError('application_database_replaced')
                        remaining=identity[2]
                        while remaining:
                            data=original.read(min(remaining,1048576))
                            if not data:
                                raise PublicationError('application_database_replaced')
                            copy.write(data)
                            remaining-=len(data)
                        if original.read(1) or cls._stamp(os.fstat(original.fileno()))!=identity:
                            raise PublicationError('application_database_replaced')
                if inventory()!=expected:
                    raise PublicationError('application_database_replaced')
                yield staged
                after=parent.lstat()
                if ((after.st_dev,after.st_ino)!=(parent_info.st_dev,parent_info.st_ino)
                        or inventory()!=expected):
                    raise PublicationError('application_database_replaced')
        except OSError as exc:
            raise PublicationError('application_database_custody') from exc
        finally:
            os.close(directory)

    @classmethod
    def _connect(cls, path):
        cls._checked(path)
        connection = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=5)
        connection.execute('PRAGMA trusted_schema=OFF')
        connection.execute('PRAGMA query_only=ON')
        return connection

    @classmethod
    def _observe(cls,path):
        with cls._private_snapshot(path) as staged:
            return cls._observe_private(staged)

    @classmethod
    def _observe_private(cls, path):
        identity = cls._checked(path)
        connection = cls._connect(path)
        try:
            connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, _MAX_BYTES)
            connection.execute('BEGIN')
            pages = connection.execute('PRAGMA page_count').fetchone()[0]
            page_size = connection.execute('PRAGMA page_size').fetchone()[0]
            if pages * page_size > _MAX_BYTES:
                raise PublicationError('application_database_limit')
            schema = connection.execute(
                "SELECT type,name,tbl_name,sql FROM sqlite_schema "
                "WHERE name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY type,name"
            ).fetchmany(_MAX_SCHEMA + 1)
            if (len(schema) > _MAX_SCHEMA or
                    any(row[0] == 'table' and 'VIRTUAL TABLE' in (row[3] or '').upper() for row in schema)):
                raise PublicationError('application_database_schema')
            version = connection.execute('PRAGMA user_version').fetchone()[0]
            schema_bytes = canonical({'schema': schema, 'user_version': version})
            data_digest = _data_digest(connection, schema_bytes)
            if cls._checked(path) != identity:
                raise PublicationError('application_database_replaced')
            return {'schema_digest': hashlib.sha256(schema_bytes).hexdigest(), 'data_digest': data_digest}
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
        # Legacy names were written in place and cannot prove completion.
        return parent / (digest('application-backup-key', {'request': operation_key, 'profile': self.profile_digest})+'.v2.sqlite')

    @staticmethod
    def _promote(source, destination):
        # Linux renameat2(RENAME_NOREPLACE) is one atomic, non-clobbering
        # publish. Hard-link promotion would leave nlink=2 after a crash.
        try:
            rename = ctypes.CDLL(None, use_errno=True).renameat2
        except AttributeError as exc:
            raise PublicationError('application_backup_atomicity_unavailable') from exc
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int
        if rename(-100, os.fsencode(source), -100, os.fsencode(destination), 1) != 0:
            error = ctypes.get_errno()
            if error == errno.EEXIST:
                return False
            raise OSError(error, os.strerror(error))
        return True

    @staticmethod
    def _sync_directory(path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _sync_backup_directories(self, destination):
        # A retry cannot tell whether the first mkdir reached durable storage.
        self._sync_directory(destination.parent)
        self._sync_directory(destination.parent.parent)

    def capture(self, root, operation_key):
        source = Path(root) / 'data' / self.database
        destination = self._backup_path(root, operation_key)
        if os.path.lexists(destination):
            # A crash after promotion but before the directory sync must not
            # return a durable receipt until the directory is synced on retry.
            result = self._evidence(destination)
            self._sync_backup_directories(destination)
            return result
        with tempfile.TemporaryDirectory(prefix='.backup-', dir=destination.parent) as stage:
            staged = Path(stage) / 'backup.sqlite'
            fd = os.open(staged, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.close(fd)
            with self._private_snapshot(source) as source_cut:
                original = self._connect(source_cut)
                try:
                    copy = sqlite3.connect(staged)
                    try:
                        deadline = time.monotonic() + 15

                        def progress(*_):
                            if time.monotonic() >= deadline:
                                raise PublicationError('application_backup_timeout')

                        original.backup(copy, pages=128, progress=progress, sleep=0.01)
                        if copy.execute('PRAGMA journal_mode=DELETE').fetchone() != ('delete',):
                            raise PublicationError('application_backup_integrity')
                    finally:
                        copy.close()
                finally:
                    original.close()
            staged.chmod(0o400)
            expected = self._evidence(staged)
            fd = os.open(staged, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            self._sync_directory(staged.parent)
            self._promote(staged, destination)
            self._sync_backup_directories(destination)
            actual = self._evidence(destination)
            if actual != expected:
                raise PublicationError('application_backup_conflict')
            return actual

    def _evidence(self, destination):
        identity = self._checked(destination)
        before = destination.lstat()
        if (stat.S_IMODE(before.st_mode) != 0o400
                or (before.st_dev, before.st_ino) != identity):
            raise PublicationError('application_backup_custody')
        connection = self._connect(destination)
        try:
            if (connection.execute('PRAGMA journal_mode').fetchone() != ('delete',)
                    or connection.execute('PRAGMA integrity_check').fetchall() != [('ok',)]):
                raise PublicationError('application_backup_integrity')
        except sqlite3.Error as exc:
            raise PublicationError('application_backup_integrity') from exc
        finally:
            connection.close()
        result = self._observe(destination)
        def stamp(info):
            return info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mode, info.st_nlink

        fd = os.open(destination, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            if stamp(os.fstat(stream.fileno())) != stamp(before):
                raise PublicationError('application_database_replaced')
            raw = stream.read(_MAX_BYTES + 1)
            if (len(raw) != before.st_size or stamp(os.fstat(stream.fileno())) != stamp(before)
                    or stamp(destination.lstat()) != stamp(before)):
                raise PublicationError('application_database_replaced')
        result['backup_digest'] = hashlib.sha256(raw).hexdigest()
        return result

    def verify_backup(self, root, operation_key, expected):
        if not isinstance(expected, dict) or set(expected) != {'schema_digest', 'data_digest', 'backup_digest'}:
            return False
        for value in expected.values():
            require_digest(value)
        try:
            return self._evidence(self._backup_path(root, operation_key)) == expected
        except FileNotFoundError:
            return False
