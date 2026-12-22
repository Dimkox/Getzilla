"""Bounded per-invocation reuse of verified common runtime archives."""

_COMMON = frozenset({'python', 'git', 'node', 'npm'})
_MAX_CACHE_BYTES = 128 * 1024 * 1024


class CommonArchives:
    """Never caches discovery metadata or relaxes installer custody checks."""

    def __init__(self):
        self._data = {}
        self._bytes = 0

    def read(self, target, fetch):
        if target.component not in _COMMON:
            return fetch(target.url)
        key = (target.component, target.version, target.url, target.sha256, target.integrity)
        if key in self._data:
            raw = self._data[key]
            target.verify(raw)
            return raw
        raw = fetch(target.url)
        target.verify(raw)
        if len(raw) <= _MAX_CACHE_BYTES - self._bytes:
            self._data[key] = raw
            self._bytes += len(raw)
        return raw
