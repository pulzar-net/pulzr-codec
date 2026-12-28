"""What running packages costs a Python service: pulzr_host (wasmtime-py)
against pulzr_package_host (this binding), each in a fresh process. Resident
memory after the import, after loading every package given, and after 1000
calls into each, plus the peak; and the size each installs.

    python3 -I measure.py <package dir>... [--markdown]
"""

import importlib.util
import json
import os
import pathlib
import subprocess
import sys

KINDS = {'gateway.json': 'adapter', 'driver.json': 'driver', 'integration.json': 'module'}
CALLS = 1000

PROBE = r'''
import importlib, json, pathlib, sys

def kib(field):
    for line in open('/proc/self/status'):
        if line.startswith(field + ':'):
            return int(line.split()[1])

host_module, packages = sys.argv[1], json.loads(sys.argv[2])
out = {'baseline': kib('VmRSS')}
h = importlib.import_module(host_module)
out['import'] = kib('VmRSS')
host = h.Host()
loaded = []
for p in packages:
    loaded.append((host.load(pathlib.Path(p['wasm']).read_bytes(), p['spec'], name=p['name']), p['event']))
out['load'] = kib('VmRSS')
state = h.MemoryState()
for i, (m, event) in enumerate(loaded):
    inst = m.instance(f'install-{i}', state=state)
    for _ in range(%d):
        inst.call(event)
out['calls'] = kib('VmRSS')
out['peak'] = kib('VmHWM')
print(json.dumps(out))
''' % CALLS


def package(d):
    d = pathlib.Path(d)
    path = next(d / n for n in KINDS if (d / n).exists())
    manifest = json.loads(path.read_text())
    spec = manifest[KINDS[path.name]]
    first = next(json.loads(l) for f in sorted((d / 'tests').glob('*.jsonl'))
                 for l in f.read_text().splitlines() if l.strip() and not l.lstrip().startswith('//'))
    return {'name': manifest.get('id', d.name), 'wasm': str(d / 'dist' / spec['module']), 'spec': spec,
            'event': first['event']}


def installed(module):
    """Octets the import's own distribution puts on disk, its native
    dependency included (wasmtime-py for pulzr_host)."""
    roots = {'pulzr_host': ['pulzr_host', 'wasmtime'], 'pulzr_package_host': ['pulzr_package_host']}[module]
    total = 0
    for r in roots:
        spec = importlib.util.find_spec(r)
        base = pathlib.Path(spec.origin).parent
        total += sum(f.stat().st_size for f in base.rglob('*') if f.is_file())
    return total


def main(args):
    markdown = '--markdown' in args
    packages = [package(a) for a in args if a != '--markdown']
    rows = {}
    for module in ('pulzr_host', 'pulzr_package_host'):
        r = subprocess.run([sys.executable, '-I', '-c', PROBE, module, json.dumps(packages)],
                           check=True, capture_output=True, text=True, env={**os.environ})
        rows[module] = {**json.loads(r.stdout.strip().splitlines()[-1]), 'disk': installed(module)}
    names = ', '.join(p['name'] for p in packages)
    if markdown:
        print(f'### Memory: {len(packages)} packages ({names}), {CALLS} calls each\n')
        print('| | pulzr_host (wasmtime-py) | pulzr_package_host |')
        print('|---|---:|---:|')
        for k, label in (('import', 'RSS after import'), ('load', 'after loading'), ('calls', f'after {CALLS} calls'),
                         ('peak', 'peak RSS')):
            a, b = rows['pulzr_host'][k] - rows['pulzr_host']['baseline'], \
                rows['pulzr_package_host'][k] - rows['pulzr_package_host']['baseline']
            print(f'| {label} (over a bare interpreter) | {a / 1024:.1f} MiB | {b / 1024:.1f} MiB |')
        print(f'| installed | {rows["pulzr_host"]["disk"] / 2**20:.1f} MiB | '
              f'{rows["pulzr_package_host"]["disk"] / 2**20:.1f} MiB |')
    else:
        print(json.dumps(rows, indent=2))


if __name__ == '__main__':
    main(sys.argv[1:])
