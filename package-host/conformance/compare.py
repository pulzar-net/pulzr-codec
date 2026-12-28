"""Compares pulzr_host's dump with pulzr-package-host's, case by case: the
answer (None when the module failed) and every metering field but cpu_ms.

    python3 -I compare.py <pulzr_host.jsonl> <pulzr-package-host.jsonl>
"""

import json
import sys


def load(p):
    with open(p) as f:
        return [json.loads(line) for line in f if line.strip()]


def main(python, rust):
    a, b = load(python), load(rust)
    if [(x['file'], x['line']) for x in a] != [(y['file'], y['line']) for y in b]:
        sys.exit(f'the hosts ran different cases: {len(a)} and {len(b)}')
    differ = 0
    for x, y in zip(a, b):
        for part in ('answer', 'usage'):
            if x[part] != y[part]:
                differ += 1
                print(f'DIFFERS {x["name"]} ({x["file"]}:{x["line"]}): {part}\n'
                      f'  pulzr_host:         {json.dumps(x[part])}\n'
                      f'  pulzr-package-host: {json.dumps(y[part])}')
    print(f'{len(a)} cases, {differ} differences')
    sys.exit(1 if differ or not a else 0)


if __name__ == '__main__':
    main(*sys.argv[1:3])
