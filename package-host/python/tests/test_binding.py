"""What the binding adds over pulzr_host's own tests: a service's Python
state store and cache are called back, a MemoryState stays native, LoadError
is pulzr_host's, and an instance read during a call never stops the
process."""

import json
import threading
import time

import pytest
import wasmtime

import pulzr_package_host as h

STATE = """(import "pz" "state_get" (func $get (param i32 i32 i32 i32) (result i32)))
           (import "pz" "state_set" (func $set (param i32 i32 i32 i32 i32) (result i32)))"""


def module(body='', imports='', data=''):
    answer = '{}'
    return wasmtime.wat2wasm(f'''(module {imports}
      (memory (export "memory") 1)
      {data}
      (data (i32.const 1024) "{answer}")
      (func (export "pz_alloc") (param i32) (result i32) i32.const 8192)
      (func (export "pz_abi") (result i32) i32.const 2)
      (func (export "pz_handle") (param i32 i32) (result i64)
        {body}
        i64.const 1024 i64.const 32 i64.shl i64.const {len(answer)} i64.or))''')


class Recording(h.StateStore):
    def __init__(self):
        self.calls, self.held = [], {}

    def get(self, install, key):
        self.calls.append(('get', install, key))
        return self.held.get((install, key))

    def set(self, install, key, value, limit, ttl=0):
        self.calls.append(('set', install, key, value, limit, ttl))
        self.held[(install, key)] = value
        return True

    def size(self, install):
        return sum(len(k) + len(v) for (i, k), v in self.held.items() if i == install and v is not None)


def test_a_python_state_store_is_called_back():
    data = '(data (i32.const 2048) "k") (data (i32.const 2056) "v")'
    body = '''(drop (call $get (i32.const 2048) (i32.const 1) (i32.const 3000) (i32.const 8)))
              (drop (call $set (i32.const 2048) (i32.const 1) (i32.const 2056) (i32.const 1) (i32.const 30)))'''
    m = h.Host().load(module(body, STATE, data), {'imports': ['state'], 'limits': {'stateKiB': 1}})
    store = Recording()
    assert m.instance('org-a', state=store).call({'event': 'tick'}) == {}
    assert store.calls == [('get', 'org-a', b'k'), ('set', 'org-a', b'k', b'v', 1024, 30)]


def test_a_memory_state_is_shared_and_read_back():
    data = '(data (i32.const 2048) "k") (data (i32.const 2056) "v")'
    body = '(drop (call $set (i32.const 2048) (i32.const 1) (i32.const 2056) (i32.const 1) (i32.const 0)))'
    m = h.Host().load(module(body, STATE, data), {'imports': ['state']})
    store = h.MemoryState()
    m.instance('a', state=store).call({'event': 'tick'})
    m.instance('b', state=store).call({'event': 'tick'})
    assert store.values == {'a': {b'k': b'v'}, 'b': {b'k': b'v'}}
    assert store.get('a', b'k') == b'v' and store.size('a') == 2


def test_load_error_is_a_value_error():
    with pytest.raises(h.LoadError) as e:
        h.Host().load(b'not wasm', {}, name='junk')
    assert isinstance(e.value, ValueError) and 'junk: not a WebAssembly module' in str(e.value)


def test_usage_rows_are_pulzr_host_s():
    host = h.Host()
    host.load(module(), {}).instance('x', labels={'org': 'o'}).call({'event': 'tick'})
    [(install, name, day, counts, labels)] = host.usage.drain()
    assert (install, name, labels) == ('x', 'module', {'org': 'o'})
    assert list(counts) == list(h.FIELDS) and counts['calls'] == 1 and len(day) == 10
    assert json.dumps(host.usage.drain()) == '[]'


def test_an_instance_read_during_a_call_never_waits_on_it():
    class Slow(Recording):
        def get(self, install, key):
            time.sleep(1)
            return super().get(install, key)

    data = '(data (i32.const 2048) "k") (data (i32.const 2056) "v")'
    body = '(drop (call $get (i32.const 2048) (i32.const 1) (i32.const 3000) (i32.const 8)))'
    m = h.Host().load(module(body, STATE, data), {'imports': ['state'], 'limits': {'stateKiB': 1}})
    instance = m.instance('org-a', state=Slow())
    answers = []
    call = threading.Thread(target=lambda: answers.append(instance.call({'event': 'tick'})), daemon=True)
    call.start()
    time.sleep(0.2)
    began = time.monotonic()
    assert (instance.install, instance.resting_until) == ('org-a', 0.0) and instance.name
    assert time.monotonic() - began < 0.5, 'a getter waited out the call'
    assert instance.exports['memory'].size() in (1, None), 'waited for the call, the GIL released'
    call.join(5)
    assert answers == [{}]
