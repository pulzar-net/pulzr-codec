"""pulzr_host's side of the conformance check: each case of a package's
tests/*.jsonl run as `pulzr-pkg test` runs it (one instance per install in a
file, state shared across files, the clock and credentials of the case that
made the instance), its answer and metering written as JSON lines, as
`pulzr-package-host test --dump` writes them.

    python3 -I pulzr_host_dump.py <package dir> <out.jsonl> [host module]

The host module is pulzr_host unless named: pulzr_package_host runs the same
cases through this crate's Python binding.
"""

import importlib
import json
import pathlib
import sys

KINDS = {'gateway.json': 'adapter', 'driver.json': 'driver', 'integration.json': 'module'}


def main(package, out, host_module='pulzr_host'):
    pulzr_host = importlib.import_module(host_module)
    pkg = pathlib.Path(package)
    path = next(pkg / n for n in KINDS if (pkg / n).exists())
    manifest = json.loads(path.read_text())
    module = manifest[KINDS[path.name]]
    host = pulzr_host.Host()
    loaded = host.load((pkg / 'dist' / module['module']).read_bytes(), module,
                       name=manifest.get('id', path.stem))
    state = pulzr_host.MemoryState()
    rows = []
    for f in sorted((pkg / 'tests').glob('*.jsonl')):
        instances = {}
        for n, line in enumerate(f.read_text().splitlines(), 1):
            if not line.strip() or line.lstrip().startswith('//'):
                continue
            case = json.loads(line)
            install = case.get('install', 'test')
            inst = instances.get(install)
            if inst is None:
                inst = instances[install] = loaded.instance(
                    install, state=state,
                    labels={'org': install, 'package': manifest.get('id'), 'version': manifest.get('version')},
                    credentials=case.get('credentials') or {},
                    clock=lambda case=case: case.get('now', 0.0))
            answer = inst.call(case['event'])
            usage = [{'install': i, 'module': m, 'counts': {k: v for k, v in c.items() if k != 'cpu_ms'},
                      'labels': labels} for i, m, _day, c, labels in host.usage.drain()]
            rows.append({'file': f.name, 'line': n, 'name': case.get('name', f'{f.name}:{n}'),
                         'answer': answer, 'usage': usage})
    with open(out, 'w') as o:
        for r in rows:
            o.write(json.dumps(r) + '\n')


if __name__ == '__main__':
    main(*sys.argv[1:4])
