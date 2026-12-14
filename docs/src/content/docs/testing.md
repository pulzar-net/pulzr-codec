---
title: Testing a codec
description: Examples, tests.json, the test, bundle and run commands, and the GitHub Action.
---

## Examples

Each `examples/*.json` in a package is one call and what it must answer:

```json
{
  "fn": "encodeDownlink",
  "input": {"ip": {"command": "status", "params": {}, "device": {"address": "192.168.1.20"},
                   "results": [{"ok": true, "status": 200, "body": "{\"on\": true}"}]}},
  "expect": {"data": {"status": "done", "data": {"on": true}}}
}
```

| Key | |
|---|---|
| `fn` | `decodeUplink` or `encodeDownlink` (the default) |
| `input` | What the codec is called with |
| `expect` | What its answer must hold |

`expect` states only what matters: an object's keys it leaves out are not
compared, so an answer may carry more (a raw dump, a memo). Numbers compare by
value (`1` is `1.0`), and `true` is not `1`. Arrays compare whole.

For a codec that drives a device, record its real answers into `results`, and
replace any real key or password in a recording with a made-up one before
keeping it.

## tests.json

A package's `tests.json` is a list of vectors, the file Pulzr's codec editor
keeps beside the codec. A vector is a frame, or an IP command run to the end.

### Frames

```json
{"name": "occupied, battery 3.6 V", "fPort": 2, "bytes": "01240e10",
 "expect": {"occupied": true, "battery_v": 3.6}}
```

`decodeUplink` is called with the bytes (hex), `fPort` (1 when left out), now
as `recvTime`, and no `variables`. `expect` is judged as Pulzr's codec editor
judges it: each top-level key named must match, numbers within 1e-6 and
anything else exactly; no `expect` means the codec must report no errors, and
`"expect": null` that it must report some.

### IP commands

A codec that drives a device on a LAN answers a command over several rounds
([Codecs for devices on a LAN](/pulzr-codec/ip-codecs.html)), so its vector is
the whole run: the command, the device, and the answer to each request the
codec asks for, in the order it asks, across rounds.

```json
{
  "name": "switch off, then read back",
  "command": "switch.off",
  "device": {"address": "192.168.1.20"},
  "results": [{"ok": true, "status": 200, "body": "{}"},
              {"ok": true, "status": 200, "body": "{\"on\": false, \"watts\": 0}"}],
  "expect": {"data": {"on": false},
             "intents": [{"method": "POST", "body": "{\"on\":false}"}, {"method": "GET"}]}
}
```

| Key | |
|---|---|
| `command`, `params` | The command, and its params with any secret ones |
| `device` | The codec's `device`: `address`, `name`, `eui`, `credentials`, and `fresh` (`{password, wifi_key, tag}`, what a run gives a codec to set on a device it adopts) |
| `memo` | The memo the run starts with. Each memo the codec gives back is the next round's |
| `results` | One answer per request, as a gateway answers: `{"ok": true, ...}` or `{"ok": false, "error": "..."}` |
| `expect` | Checked against the last answer. `status`: `done` when left out. `reason`: exactly. `error`: contains it. `data`, `state`: as an example's `expect`. `intents`: every request asked, in order. `login`, `wifi`, `memo`: the last given, `null` for none |

`encodeDownlink({ip: {command, params, device, results, memo}})` is called
with the answers so far until it answers `done` or `failed`; a codec's own
`errors` end the run as failed. The vector also fails when the codec asks for
an answer `results` does not have, asks for fewer than it has, is still
pending after 40 rounds, or puts `device.fresh`'s password or Wi-Fi key
anywhere but its requests, `login` and `wifi`.

## Commands

| Command | |
|---|---|
| `pulzr-codec test <dir> [lib=path ...]` | Every example and every `tests.json` vector through the package's codec, its libraries bundled. Prints one line a test and exits non-zero when one fails, or when there are none |
| `pulzr-codec bundle <dir> [lib=path ...]` | Prints the codec with its library modules ahead of it |
| `pulzr-codec run <customer\|library> <fn> <codec.js> <input.json>` | One call |

A library comes from GitHub at the tag `device.json` names (`GITHUB_TOKEN` is
used when set, for the rate limit), or from a local directory given as
`name=path`, which is how a library and the types built on it are tested
together:

```sh
pulzr-codec test types/plug tuya=.
```

## In GitHub Actions

The repository is an action: it downloads the release it is pinned to and runs
`pulzr-codec test` on the package.

```yaml
name: tests
on: [push, pull_request]
jobs:
  codec:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: pulzar-net/pulzr-codec@v0.2.0
        with:
          path: .            # the package directory
```

| Input | |
|---|---|
| `path` | The package directory, `.` when left out |
| `version` | Another release to test with; the pinned one when left out |
| `libraries` | Libraries from local directories, `name=path`, space-separated |

It runs on Linux (x86_64, aarch64) and macOS (Apple silicon) runners. A
package linked to Pulzr with **Deploy when its tests pass** is deployed when
its push's GitHub Actions runs pass.
