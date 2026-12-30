# pulzr-codec

A sandboxed runtime for IoT device codecs: the small programs that turn a
device's bytes into readings and a command into what the device understands.
JavaScript codecs (The Things Stack and ChirpStack payload formatters,
zigbee-herdsman-converters, Z-Wave JS, codecs for devices on a LAN) run on one
shared QuickJS engine compiled to WebAssembly; native codecs written in Rust
run as their own small modules. All of them run on
[wasmtime](https://wasmtime.dev), against one small, versioned host API, with
hard limits on time and memory.

It is the runtime [Pulzr](https://pulzr.net) runs every codec in. It is also a
command-line tool for writing, bundling and testing a codec exactly as it will
run, and a service you can run yourself.

[![ci](https://github.com/pulzar-net/pulzr-codec/actions/workflows/ci.yml/badge.svg)](https://github.com/pulzar-net/pulzr-codec/actions/workflows/ci.yml)
[Docs](https://oss.pulzr.net/pulzr-codec/) ·
[Releases](https://github.com/pulzar-net/pulzr-codec/releases) ·
[Community codecs](https://github.com/pulzar-net/community-ip-codecs)

## Quick start

Download a release for your platform: the archive holds `pulzr-codec` and
`engine.wasm`, which it finds beside itself.

```sh
curl -sSL https://github.com/pulzar-net/pulzr-codec/releases/download/v0.2.0/pulzr-codec-v0.2.0-aarch64-apple-darwin.tar.gz | tar xz
cd pulzr-codec-v0.2.0-aarch64-apple-darwin
./pulzr-codec test examples/http-plug   # from a checkout of this repository
```

A codec package is a directory: `device.json`, `decoder.js`,
`examples/*.json` (each a call and what it must answer) and `tests.json` (frames
and what they decode to, and commands run to the end against scripted
answers). `test` runs every one through the codec as the runtime will:

```
ok    status-answered.json
ok    status-asks.json
ok    switch-off.json
ok    unreachable.json
ok    tests.json: status
ok    tests.json: switch off, then read back
ok    tests.json: unreachable
ok    tests.json: an unknown command
ok    tests.json: nothing to decode
```

In a codec's own repository, the same test is a GitHub Action, pinned to a
release ([Testing](https://oss.pulzr.net/pulzr-codec/testing.html)):

```yaml
- uses: actions/checkout@v7
- uses: pulzar-net/pulzr-codec@v0.2.0
  with:
    path: .
```

| Command | What it does |
|---|---|
| `pulzr-codec test <dir> [lib=path ...]` | Runs `<dir>/examples/*.json` and `<dir>/tests.json` through the package's codec, its libraries bundled; exits non-zero when one fails |
| `pulzr-codec bundle <dir> [lib=path ...]` | Prints the codec with the library modules it requires ahead of it |
| `pulzr-codec run <customer\|library> <fn> <codec.js> <input.json>` | One call, its whole answer on stdout and its time on stderr |
| `pulzr-codec serve` | The HTTP service (below) on port 5600 |
| `pulzr-codec build-serve` | The compile service for native codecs, on port 5700 (Dockerfile target `builder`) |
| `pulzr-codec build <lib.rs>` | One native codec compiled as `build-serve` would |
| `pulzr-codec bench ...` | The latency and throughput measurements below |

## Writing a codec

The interface is The Things Stack's: `decodeUplink(input)` and
`encodeDownlink(input)` answer `{data}` or `{errors}`.

```js
function decodeUplink(input) {   // input.bytes (numbers), input.fPort, input.recvTime
  var b = input.bytes;
  return { data: { temperature: ((b[0] << 8) | b[1]) / 100, battery: b[2] } };
}
```

A codec is a plain script: functions it defines are globals, as payload
formatters written for LoRaWAN network servers expect. `input.recvTime` is a
`Date`, `input.variables` always an object, NaN and Infinity are dropped from
the answer, and a codec that names `Buffer` gets Node's.

### Codecs for devices on a LAN

A device that speaks its own protocol over IP (a camera's HTTP API, a smart
plug's TCP protocol) is driven by a codec that answers each command with the
requests to make, and is called again with each answer:

```js
function encodeDownlink(input) {
  var ip = input.ip;                         // {command, params, device, results, memo}
  var r = (ip.results || [])[0];
  if (!r) return { data: { status: 'pending', intents: [
    { op: 'ip.http', method: 'GET', path: '/api/relay', port: 80 } ] } };
  if (!r.ok) return { data: { status: 'failed', reason: 'undeliverable', error: r.error } };
  return { data: { status: 'done', data: JSON.parse(r.body) } };
}
```

The caller makes each request (`ip.http`, `ip.tcp`, `ip.udp`) against the
device's address and calls the codec again from the start with the answers in
`results`. A codec keeps what it learns about a device across commands in
`memo`. `examples/http-plug` is a complete package; the
[docs](https://oss.pulzr.net/pulzr-codec/ip-codecs/) cover requests, logins
and reaching a vendor's cloud.

### Libraries

A codec can take a library's modules instead of carrying their code. The
package names its libraries in `device.json`, by repository and tag, and the
codec requires the modules it needs:

```json
"libraries": {"tuya": {"repo": "The1TrueJoe/pulzr-tuya", "ref": "v1.0.1"}}
```

```js
var plug = require('tuya/plug');
```

A library is a repository with `pulzr-library.json` naming its modules:

```json
{"name": "tuya", "modules": {"local": "lib/local.js", "plug": "lib/plug.js", "light": "lib/light.js"}}
```

Bundling (`src/bundle.rs`) puts the modules the codec requires, and what they
require, ahead of the codec, each in a function of its own, and nothing else:
a plug's codec carries the plug module and the protocol under it, not the
light. Only literal ids are followed, so the bundle is exactly what the
source says. The bundle is one plain script; nothing of libraries reaches the
engine. [pulzr-tuya](https://github.com/The1TrueJoe/pulzr-tuya) is one.

### Native codecs

A tiny core-WASM interface, no component model: a module that imports nothing
but `pulzr:codec/v1` and exports `memory`, `pulzr_alloc(len) -> ptr` and
`pulzr_decode(ptr, len, port) -> status`. Readings go out through `emit`,
errors through `log`; status 0 is `{data}`, anything else an error. The
[pulzr-codec-sdk](https://crates.io/crates/pulzr-codec-sdk) crate writes the
plumbing:

```rust
use pulzr_codec_sdk::{emit_bool, emit_number};

fn decode(b: &[u8], _port: u8) -> Result<(), String> {
    if b.len() < 4 { return Err("4 bytes expected".into()) }
    emit_bool("door_open", b[0] & 1 != 0);
    emit_number("temperature", i16::from_be_bytes([b[1], b[2]]) as f64 / 100.0);
    Ok(())
}
pulzr_codec_sdk::codec!(decode);
```

`examples/native-sample` builds to a module of a few tens of kilobytes, held to
the same limits as a JS codec.

## The host API, `pulzr:codec/v1`

What a codec cannot do well in the sandbox, the host does: core WASM imports
from the module `pulzr:codec/v1`, which JavaScript codecs see as the `pulzr`
global.

| Import | JavaScript | Vectors |
|---|---|---|
| `hash(alg, data, len)` | `pulzr.md5(b)`, `pulzr.sha1(b)`, `pulzr.sha256(b)` | RFC 1321 suite, FIPS 180-2 A and B |
| `hmac(alg, key, kl, data, len)` | `pulzr.hmac('md5' \| 'sha1' \| 'sha256', key, b)` | RFC 2202, RFC 4231 |
| `cipher(alg, mode, flags, key, kl, iv, ivl, data, len)` | `pulzr.encrypt(c, b)`, `pulzr.decrypt(c, b)` (AES ECB, CBC, CTR; DES and 3DES) | FIPS-197 C, SP 800-38A F.2.1 / F.5.1, FIPS 81, SP 800-67 |
| `aead(alg, flags, key, kl, nonce, nl, aad, al, data, len)` | the same, `mode: 'gcm'` | McGrew-Viega GCM test cases 2, 4, 16 |
| `base64(op, data, len)` | `pulzr.base64.encode`, `.decode` | RFC 4648 §10 |
| `crc(name, nl, data, len)` | `pulzr.crc(name, b)` | Catalogue check values of `"123456789"` |
| `xml(data, len)` | `pulzr.xml(text)` | An ONVIF answer: entities, CDATA, prefixes |
| `pb(op, schema, sl, type, tl, data, len)` | `pulzr.pb.encode(schema, type, value)`, `pulzr.pb.decode(schema, type, b)` | protobuf.dev's Encoding guide; the proto3 JSON mapping |
| `emit(key, kl, json, jl)` | `pulzr.emit(key, value)` | |
| `log(level, msg, len)` | | |
| `take(dst)` | | |

`pulzr.utf8.encode(s)` and `.decode(b)` are the engine's own. A
variable-length answer is returned as its length; the guest allocates and
calls `take(dst)`.

Every call follows four rules:

1. **Pure.** Deterministic, no I/O, no clock, no storage, no network. What
   touches the world stays a request the caller makes, so replay, audit and
   offline behavior keep working; state goes through `memo`.
2. **Well specified, and expensive in the sandbox.** A named algorithm or
   format. Conveniences belong in a library.
3. **Versioned.** A module imports the version it was written for; one that
   imports a version or a call this runtime lacks is refused at load. A call
   never changes in place, and an algorithm's number is never reused: a new
   one is added, and a host without it answers -1.
4. **Standard test vectors** for every call (`tests/vectors.rs`).

A codec that needs a call the API lacks can propose it:
[CONTRIBUTING.md](CONTRIBUTING.md#proposing-a-host-call) says how, with a pull
request or as an issue for the maintainers to build.

## Running the service

`pulzr-codec serve` answers on port 5600 (`PORT`), with `engine.wasm` beside
the binary or at `PULZR_ENGINE`:

| Route | Body | Answer |
|---|---|---|
| `POST /decode`, `/encode` | `{package_hash, decoder_source \| decoder_wasm, input}` | the codec's answer |
| `POST /library/decode`, `/library/encode` | `{package_hash, decoder_source?, input}` (the source once, then the hash alone) | the codec's answer |
| `POST /bundle` | `{codec, libraries: {name: {label, manifest, files}}}` | `{source, sha256, modules}`, or 422 with what to fix |
| `GET /health` | | the limits and how busy it is |

A codec's failure is an answer (200 with `errors`), not a fault of the
service. Compiled codecs are cached by `package_hash`.

### Who may call it

| `PULZR_CODEC_AUTH` | Who may call |
|---|---|
| `none` | Anyone who can reach it. It then binds 127.0.0.1 unless `BIND` names another address, so a laptop or a gateway serves itself |
| `oidc` (the default when `OIDC_ISSUER` is set) | A bearer token signed (RS256) by a key from `OIDC_JWKS_URL`, from one of `OIDC_ISSUER` (comma-separated), carrying `OIDC_ROLE` in `resource_access[OIDC_CLIENT_ID].roles` (a Keycloak client role) |
| unset | Nobody: every call is refused, so a deployment that forgot its settings is closed, not open |

### Limits

| Variable | Default | |
|---|---|---|
| `DECODER_TIME_MS` | 50 | A call's time |
| `DECODER_MEMORY_BYTES` | 16 MiB | A codec's heap |
| `DECODER_WORKERS`, `DECODER_MAX_QUEUE` | CPUs up to 4, 64 | Calls at once, and waiting |
| `DECODER_CACHE_ENTRIES` | 1,024 | Warm instances |
| `DECODER_ARTIFACT_BYTES` | 256 MiB | Compiled codecs kept beyond them |
| `LIBRARY_TIME_MS`, `LIBRARY_LOAD_MS` | 1,000, 3,000 | A library codec's call, and its first load |
| `LIBRARY_MEMORY_BYTES`, `LIBRARY_CACHE_BYTES` | 32 MiB, 192 MiB | |
| `LIBRARY_WORKERS`, `LIBRARY_MAX_QUEUE` | 1, 32 | |

What happens at a limit (`tests/limits.rs`):

| Case | Answer | Within |
|---|---|---|
| A loop | `decoder exceeded 50 ms` | 0.5 s |
| Catastrophic regex backtracking | `decoder exceeded 50 ms` | 0.5 s |
| Allocation without end | `decoder exceeded 16 MB` | |
| Recursion without end | `decoder threw: InternalError: stack overflow` | |
| A throw | `decoder threw: Error: boom`, and the next call is a fresh instance | |
| Four codecs looping at once | 50 calls of another codec answer meanwhile | 1.5 s |
| A native codec importing `pulzr:codec/v2`, WASI or an unknown call | refused at load | |

## Security

A codec is someone else's code. It runs in a WebAssembly instance with no
imports but the host API: no filesystem, no network, no clock, no
environment. Time is bounded by wasmtime's epoch interruption, checked inside
the engine's own loops (a backtracking regex included); memory by QuickJS's
allocator limit and a cap on the instance's linear memory. A codec that
throws, loops, runs out of memory or traps has its instance dropped whole;
the next call starts from the snapshot. A panic in the host ends that call as
an error and nothing else.

The compile service (`build-serve`) runs rustc on the source it is given. A
source cannot run code at compile time (no Cargo, no build scripts, no
procedural macros: the only crate it may use is the SDK), but it can read
files with `include_bytes!`. Run it where there is nothing to read (no
secrets in its environment or on its disk, no service account token, a
read-only root filesystem), as the Dockerfile's `builder` image and the
example deployment do. It builds one source at a time, in a directory with an
unguessable name, so one caller cannot read another's.

Report a vulnerability privately: [SECURITY.md](SECURITY.md).

## How it works

| Step | Where | Cost (small codec, Linux) |
|---|---|---|
| Compile: the source to QuickJS bytecode, in a fresh engine instance, wrapped as an artifact module | `runtime.rs` `compile_js`, `artifact.rs` | 3.8 ms, once per codec |
| Instantiate: the engine from its Wizer snapshot and the artifact, which copies its bytecode in (`memory.init`) and evaluates the codec's top level | `runtime.rs` `instantiate` | 0.13 ms |
| Call: `decodeUplink` / `encodeDownlink` through the engine's entry scripts | `engine/js/prelude.js` | 0.019 ms p50 |
| Keep warm, or drop the instance after any failure | `runtime.rs` | |

It builds on [Javy](https://github.com/bytecodealliance/javy): QuickJS-ng
through rquickjs, Wizer (as it ships with wasmtime) to snapshot the
initialized engine, and Javy's dynamic-linking layout, where a codec is a
small module that carries its bytecode as a passive data segment and calls
the shared engine. Where it departs, and why:

- Codecs are compiled as global scripts, not ES modules: payload formatters
  define their functions as globals.
- The artifact module is a dozen instructions written with `wasm-encoder`.
- Instances are kept warm, so QuickJS's cycle collector runs (Javy's programs
  run once and never need it).
- On WASI, quickjs-ng's `malloc_usable_size` is 0, so neither its memory limit
  nor its GC would fire; rquickjs's `rust-alloc` allocator records real sizes.

## Compatibility and performance

The runtime answers the same as the quickjs-emscripten runtime it replaced,
byte for byte, across public corpora:

| Suite | Codecs | Cases | Same |
|---|---|---|---|
| The Things Network device repository, every codec with examples | 679 | 3,365 | 3,358 |
| ChirpStack device profiles, every codec with test files | 79 | 445 | 445 |
| zigbee-herdsman-converters 26.136.0: golden devices' frames, configure and commands, and the lookup for every model id | 6 | 4,896 | 4,896 |

The differences are the newer engine's (QuickJS-ng's error wording, a
correctly rounded `Math.log`, the spec's `toFixed` rounding, which TTN's own
expected outputs agree with) and limits enforced where they are hit rather
than by killing a worker afterwards.

Measured on Linux (aarch64, one call at a time per process); small is a 13.8
KB TTN codec, large a 2.4 MB zigbee-herdsman-converters bundle:

| | quickjs-emscripten | pulzr-codec |
|---|---|---|
| Small, cold (first call of a codec never seen) | 17.6 ms | 3.8 ms |
| Small, evicted (compiled, not warm) | 8.2 ms | 0.13 ms |
| Small, warm p50 / p99 | 0.035 / 0.062 ms | 0.019 / 0.030 ms |
| Large, cold / evicted | 322 / 287 ms | 280 / 60 ms |
| Throughput, one core, small codec | 31,400 calls/s | 50,400 calls/s |
| Resident, 256 codecs warm | 1,123 MB | 290 MB |
| Resident, 2,048 codecs warm | 2,545 to 7,448 MB | about 1,700 MB |

Crypto as host calls matters most for codecs that sign in to a vendor's
cloud: opening a Tuya Smart Life account's device list (AES-GCM, HMAC-SHA256,
MD5, base64) took 44.5 ms for 43 KB in plain JavaScript, near the 50 ms
limit, and takes 4.2 ms with `pulzr.*`; 1.4 MB takes 46.8 ms.

On macOS the resident figures are higher: wasmtime's copy-on-write memory
images need Linux's memfd.

## Extension modules

[`package-host/`](package-host) is `pulzr-package-host`, the host for
[pulzr-package-sdk](https://github.com/pulzar-net/pulzr-package-sdk)
extension modules: gateway support packages, carrier drivers and
integrations. It is the SDK's Python host, `pulzr_host`, in Rust, on the same
wasmtime as the codecs (one lockfile, two engines: codecs are bounded by
epochs, packages by fuel, which is what metering bills): the ABI, the limits,
the `pz` host functions, the metering and the breaker, call for call. It also
runs the login recipes integration packages carry for device web UIs.

```sh
cargo build --release -p pulzr-package-host
./target/release/pulzr-package-host test path/to/package   # tests/*.jsonl, as pulzr-pkg test runs them
```

CI holds it to `pulzr_host`: pulzr_host's own tests, ported one for one, and
the SDK's packages run through both hosts with every answer and metering
field compared. [Extension modules](https://oss.pulzr.net/pulzr-codec/packages.html)
has the rest.

## Building

```sh
rustup target add wasm32-wasip1 wasm32-unknown-unknown
cd engine && cargo build --release && cd ..
cargo build --release
./target/release/pulzr-codec wizer engine/target/wasm32-wasip1/release/pulzr_js_engine.wasm engine.wasm
cargo test --release
```

The engine needs libclang; rquickjs-sys fetches wasi-sdk itself.
`docker build .` builds the service image, and `docker build --target builder
.` the compile service.

## Contributing

Issues and pull requests are welcome: [CONTRIBUTING.md](CONTRIBUTING.md). A
new host call is the most useful contribution and has its own process there.

## License

Apache-2.0. `engine/js/buffer.js` bundles MIT-licensed libraries; see
[NOTICE](NOTICE).
