"""Checked worker and transactional current-user PATH operations for Windows uninstall."""
import ctypes
import sys
from contextlib import contextmanager
from pathlib import Path


def check_worker(targets):
    locations = (sys.executable, sys.prefix, sys.base_prefix)
    if not Path(sys.executable).is_file() or any(
        Path(location).resolve(strict=True).is_relative_to(target)
        for location in locations for target in targets
    ):
        raise ValueError('retain installation: running interpreter is inside a removal target')
    if any(Path.cwd().resolve().is_relative_to(target) for target in targets):
        raise ValueError('launch uninstall with a working directory outside the removal targets')


def path_updates(backend, targets, checkout, state_bin):
    """Plan one checked PATH update per independently retired filesystem target."""
    required = (checkout / 'bin', checkout / '.venv' / 'Scripts')
    selected = {checkout: list(required)} if checkout in targets else {}
    for target in targets:
        if state_bin.is_relative_to(target) and state_bin not in selected.get(target, ()):
            selected.setdefault(target, []).append(state_bin)
    if not selected:
        return {}
    current = backend.read()
    changes = {}
    for target, names in selected.items():
        value, kind = current
        entries = value.split(';')
        removed = []
        for name in names:
            count = sum(entry.lower() == str(name).lower() for entry in entries)
            if count > 1 or (not count and target == checkout and name in required):
                raise ValueError(f'retain {target}: missing or ambiguous installer PATH registration')
            if count:
                removed.append(name)
        owned = {str(name).lower() for name in removed}
        updated = ';'.join(entry for entry in entries if entry.lower() not in owned), kind
        changes[target] = current, updated, tuple(removed)
        current = updated
    return changes


class UserPath:
    def __init__(self, subkey='Environment'):
        self.subkey = subkey

    @staticmethod
    def _value(key):
        import winreg
        value, kind = winreg.QueryValueEx(key, 'Path')
        if kind not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) or not isinstance(value, str) or '\x00' in value:
            raise ValueError('retain unsupported user PATH')
        return value, kind

    def read(self):
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.subkey, 0, winreg.KEY_QUERY_VALUE) as key:
            return self._value(key)

    @contextmanager
    def transaction(self, expected, updated):
        """Stage a compare-and-set. Closing an uncommitted KTM transaction rolls it back."""
        import winreg
        from ctypes import wintypes as w
        try:
            ktm = ctypes.WinDLL('KtmW32', use_last_error=True)
            create = ktm.CreateTransaction
            finish = ktm.CommitTransaction
            close = ctypes.WinDLL('kernel32', use_last_error=True).CloseHandle
            open_key = ctypes.WinDLL('advapi32', use_last_error=True).RegOpenKeyTransactedW
        except (AttributeError, OSError):
            raise OSError('transactional user PATH access is unavailable') from None
        create.argtypes = [w.LPVOID, w.LPVOID, w.DWORD, w.DWORD, w.DWORD, w.DWORD, w.LPWSTR]
        create.restype = w.HANDLE
        finish.argtypes = close.argtypes = [w.HANDLE]
        finish.restype = close.restype = w.BOOL
        open_key.argtypes = [w.HKEY, w.LPCWSTR, w.DWORD, w.DWORD, ctypes.POINTER(w.HKEY), w.HANDLE, w.LPVOID]
        open_key.restype = w.LONG
        transaction = create(None, None, 0, 0, 0, 60000, None)
        if transaction == w.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            result = w.HKEY()
            code = open_key(w.HKEY(-2147483647), self.subkey, 0, winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE,
                            ctypes.byref(result), transaction, None)
            if code:
                raise ctypes.WinError(code)
            try:
                if self._value(result.value) != expected:
                    raise ValueError('user PATH changed; inspect a fresh plan')
                value, kind = updated
                if updated != expected:
                    winreg.SetValueEx(result.value, 'Path', 0, kind, value)
            finally:
                winreg.CloseKey(result.value)
            def commit():
                if not finish(transaction):
                    raise ctypes.WinError(ctypes.get_last_error())
            yield commit
        finally:
            close(transaction)


def observe_tree(path, checkout, observe):
    """Walk checked directory chains, rejecting reparse points before descending."""
    import stat
    from . import fsx
    from .component_state import BoundRoot
    root = path.lstat()
    if fsx.is_link(root):
        raise ValueError(f'retain reparse point: {path}')
    observe('', root)
    if not stat.S_ISDIR(root.st_mode):
        return
    with BoundRoot(path) as binding:
        pending = [Path()]
        while pending:
            directory = pending.pop()
            with binding.parent((directory / 'entry').as_posix()) as (parent, _, check):
                with fsx.scandir(parent) as listing:
                    names = sorted(entry.name for entry in listing)
                for name in names:
                    relative = directory / name
                    info = fsx.lstat_at(parent, name)
                    if fsx.is_link(info):
                        raise ValueError(f'retain reparse point in {path}')
                    if stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
                        raise ValueError(f'retain shared file in {path}')
                    if info.st_dev != root.st_dev or (name.lower() == '.git' and not (checkout and relative == Path('.git'))):
                        raise ValueError(f'retain mounted or nested project in {path}')
                    observe(str(relative), info)
                    if stat.S_ISDIR(info.st_mode):
                        pending.append(relative)
                check()


@contextmanager
def retiring_path(backend, registration, path, stamp, tree_stamp, *, checkout):
    """Commit PATH only after a reversible detach and revalidation of the captured entry."""
    original, updated = registration
    committed = False
    try:
        with backend.transaction(original, updated) as publish:
            def commit():
                nonlocal committed
                publish()
                committed = True
            yield commit
    except (ValueError, OSError):
        # If retirement failed with the intact target restored, restore its
        # registration only while it still exactly matches our own publication.
        if (committed and updated != original and path.exists()
                and tree_stamp(path, checkout=checkout) == stamp):
            with backend.transaction(updated, original) as restore:
                restore()
        raise
