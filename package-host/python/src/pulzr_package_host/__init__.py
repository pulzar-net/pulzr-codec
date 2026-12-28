"""pulzr-package-host for Python: the extension module host the platform's
Rust services run, with pulzr_host's names, so a Python service runs
packages on the same runtime by changing its import.

    import pulzr_package_host as pulzr_host

    host = pulzr_host.Host(max_fuel=100_000_000)
    module = host.load(wasm, manifest_module, name='acme-gateway 1.0.0')
    instance = module.instance('org-a/acme-gateway', state=store, cache=cache)
    answer = instance.call({'event': 'tick', 'now': 1795000000.0}, credentials={'api_key': '...'})
    host.usage.drain()   # per install, module and day, for the caller's metering

A service's own StateStore and Cache subclasses, a requests session and its
clocks are called from the host as pulzr_host calls them. A MemoryState, and
an instance given no state, cache or session, stay in Rust.
"""

import json
import time

from . import _core
from ._core import (ABI_VERSIONS, BREAKER_FAILURES, BREAKER_SECONDS, DEFAULT_FUEL, DEFAULT_MEMORY_MIB,
                    DEFAULT_STATE_KIB, MAX_ANSWER, MAX_FUEL, MAX_KEY, MAX_MEMORY_MIB, MAX_STATE_KIB, MAX_TTL_S,
                    LoadError)

__all__ = ['Host', 'Module', 'Instance', 'LoadError', 'Cache', 'MemoryCache', 'HttpError', 'MemoryState',
           'StateStore', 'Usage', 'ABI_VERSIONS', 'MAX_FUEL', 'MAX_TTL_S']

ABI_VERSIONS = tuple(ABI_VERSIONS)
MAX_BATCH = _core.HTTP_MAX_BATCH
MAX_REQUESTS = _core.HTTP_MAX_REQUESTS
FIELDS = ('calls', 'fuel', 'cpu_ms', 'traps', 'timeouts', 'peak_memory', 'http_requests', 'http_cached', 'http_timeouts',
          'http_bytes_out', 'http_bytes_in', 'state_bytes')


class HttpError(Exception):
    """A request refused before it was made; answered to the module, not raised."""


class StateStore:
    """Per install, a few small values by key, `limit` octets in all, each
    for `ttl` seconds or until replaced (`ttl` 0)."""

    def get(self, install, key):
        """The value (bytes) or None."""
        raise NotImplementedError

    def set(self, install, key, value, limit, ttl=0):
        """Store `value` (None deletes). False, storing nothing, when the
        install would hold more than `limit` octets of keys and values."""
        raise NotImplementedError

    def size(self, install):
        """Octets the install holds now, keys and values."""
        raise NotImplementedError


class MemoryState(StateStore):
    """State in memory, held in Rust: instances given it never call back into Python."""

    def __init__(self, clock=time.time):
        self._native = _core.NativeMemoryState(None if clock is time.time else clock)

    @property
    def values(self):
        """install -> {key: value}, a copy."""
        return self._native.values()

    def get(self, install, key):
        return self._native.get(install, key)

    def set(self, install, key, value, limit, ttl=0):
        return self._native.set(install, key, value, limit, ttl)

    def size(self, install):
        return self._native.size(install)


class Cache:
    """A GET's answer kept for `cache` seconds, per install."""

    def get(self, key):
        raise NotImplementedError

    def put(self, key, value, ttl):
        raise NotImplementedError

    def drop(self, *keys):
        raise NotImplementedError


class MemoryCache(Cache):
    def __init__(self, clock=None):
        self._clock = clock or time.monotonic
        self._items = {}

    def get(self, key):
        item = self._items.get(key)
        if item is None or item[1] < self._clock():
            self._items.pop(key, None)
            return None
        return item[0]

    def put(self, key, value, ttl):
        self._items[key] = (value, self._clock() + ttl)

    def drop(self, *keys):
        for k in keys:
            self._items.pop(k, None)


class _JsonCache:
    """A Cache, as the host calls it: values as JSON text."""

    def __init__(self, cache):
        self._cache = cache

    def get(self, key):
        held = self._cache.get(key)
        return json.dumps(held) if isinstance(held, dict) else None

    def put(self, key, text, ttl):
        self._cache.put(key, json.loads(text), ttl)

    def drop(self, *keys):
        self._cache.drop(*keys)


def _session(session):
    """A requests session, as the host calls it: pulzr_host's request, and
    what it raised by name."""
    import requests

    def send(method, url, headers, body, timeout, max_body):
        try:
            r = session.request(method, url, headers=dict(headers), data=body, timeout=timeout,
                                allow_redirects=False, stream=True)
            raw = r.raw.read(max_body + 1, decode_content=True)
        except requests.Timeout:
            return ('timeout',)
        except requests.RequestException as e:
            return ('error', type(e).__name__)
        except Exception as e:  # urllib3's read timeout, raised past requests by raw.read
            return ('timeout',) if 'Timeout' in type(e).__name__ else ('error', type(e).__name__)
        return ('ok', r.status_code, [(k, v) for k, v in r.headers.items()], raw)
    return send


class _Memory:
    def __init__(self, native):
        self._native = native

    def size(self, _store=None):
        return self._native.memory_pages()


def _clock(f, default):
    return None if f is None or f is default else f


class Usage:
    """What the modules cost, by install, module and UTC day, until drained."""

    def __init__(self, host):
        self._host = host

    def drain(self):
        """[(install, module, day, {field: value}, labels)], and nothing kept."""
        return [(i, m, d, {f: c.get(f, 0) for f in FIELDS}, labels)
                for i, m, d, c, labels in json.loads(self._host.drain_usage())]


class Host:
    """One engine, with fuel metering, for every module it loads."""

    def __init__(self, max_fuel=MAX_FUEL, clock=time.time):
        self._native = _core.Host(max_fuel, _clock(clock, time.time))
        self.max_fuel = max_fuel
        self.usage = Usage(self._native)

    def load(self, wasm, spec, name='module'):
        """A compiled module, checked against its manifest's module object
        `spec`: the exports the ABI needs, and no import it did not declare."""
        return Module(self._native.load(bytes(wasm), json.dumps(spec), name), spec)


class Module:
    def __init__(self, native, spec):
        self._native, self.spec = native, spec
        self.name = native.name
        self.imported = set(native.imported)
        self.fuel, self.memory_limit, self.state_limit = native.fuel, native.memory_limit, native.state_limit

    def instance(self, install, state=None, cache=None, session=None, credentials=None, clock=time.time,
                 monotonic=time.monotonic, labels=None):
        """One install's instance, as pulzr_host's Module.instance makes it."""
        if isinstance(state, MemoryState):
            state = state._native
        native = self._native.instance(
            install,
            state=state,
            cache=_JsonCache(cache) if cache is not None else None,
            http=_session(session) if session is not None else None,
            credentials=json.dumps(credentials or {}),
            clock=_clock(clock, time.time),
            # Always the caller's: resting_until is on its scale, as pulzr_host's is.
            monotonic=monotonic,
            labels=json.dumps(dict(labels or {})),
        )
        return Instance(self, install, native, labels)


class Instance:
    """A module's instance for one install, made again after any failure."""

    def __init__(self, module, install, native, labels=None):
        self.module, self.install, self._native = module, install, native
        self.labels = dict(labels or {})
        self.name = native.name

    @property
    def resting_until(self):
        return self._native.resting_until

    # pulzr_host's view of the live instance, as far as a caller reads it: its
    # memory's size.
    store = None

    @property
    def exports(self):
        return {'memory': _Memory(self._native)}

    def call(self, event, credentials=None):
        """The module's answer to one event, or None after any failure.
        `credentials` (opened, by field) fill this call's `pz.http`
        placeholders, else the instance's."""
        answer = self._native.call(json.dumps(event), None if credentials is None else json.dumps(credentials))
        return None if answer is None else json.loads(answer)
