---
title: Extension modules
description: pulzr-package-host runs pulzr-package-sdk modules (gateway packages, carrier drivers, integrations) on the same wasmtime as the codecs.
---

`pulzr-package-host` (the `package-host/` crate) is the host for
[pulzr-package-sdk](https://oss.pulzr.net/pulzr-package-sdk/) modules. It
implements [the ABI](https://oss.pulzr.net/pulzr-package-sdk/abi.html) exactly
as the SDK's Python host, `pulzr_host`, does, so a module that passes
`pulzr-pkg test` runs the same here.

## Embedding it

```rust
use pulzr_package_host::{Host, InstanceOptions};
use serde_json::json;

let host = Host::new(100_000_000)?; // the service's fuel cap
let module = host.load(&wasm, &manifest["adapter"], "acme-gateway 1.0.0")?;
let mut instance = module.instance("org-a/acme-gateway", InstanceOptions {
    state: Some(state_store),   // your StateStore
    labels: labels,             // org, package, version: into metering
    ..Default::default()
});
let answer = instance.call(&json!({"event": "tick", "now": now}), None);
let rows = host.usage().drain(); // per install, module and UTC day
```

A call blocks its thread on the module and on `pz.http`: from async code, run
it in `spawn_blocking`. Calls on one instance take `&mut`, one at a time.

| Piece | Default | Bring your own |
|---|---|---|
| `state` | `MemoryState` | `StateStore` (a database, Redis) |
| GET cache | `MemoryCache` | `http::Cache` |
| `pz.http` | `ReqwestClient` (rustls, no redirects) | `http::HttpClient` |
| Clocks | system | `InstanceOptions::clock`, `monotonic` |

## Same as pulzr_host

| | |
|---|---|
| Limits | fuel per call (`limits.fuel`, capped by the host), linear memory (`memoryMiB`, at most 256), state (`stateKiB`, at most 1024) |
| Load | only the `pz` imports the manifest declares, with their signatures; the four exports |
| Calls | the event written as Python's `json.dumps(event, separators=(',', ':'))` writes it (ASCII escapes, Python's float repr), so a module allocates and spends the same fuel on it; `pz.http` answers as `json.dumps(out)` |
| `pz.http` | HTTPS to declared hosts, credential placeholders filled in and echoed secrets hidden, batches of 128 on 24 threads, 512 a call, the per-install GET cache |
| Failure | a trap, fuel or memory run out, or an answer that is not an object: logged by the event's kind, the instance made again; five in a row rest it 60 s |
| Metering | calls, fuel, CPU ms, traps, timeouts, peak memory, HTTP requests, cached, timed out, octets out and in, state held |

Two differences, both deliberate: a response body that times out while being
read is answered `Timeout` (pulzr_host's trap there is a bug), and the default
client sends its own User-Agent.

## Testing a package

```sh
pulzr-package-host test path/to/package -v
```

runs `tests/*.jsonl` as `pulzr-pkg test` does: an instance per install in a
file, state shared across files, `expect` and `expect_contains`, and the
answer checks the platform makes. JSON Schema validation of manifests and
protocol bodies stays in `pulzr-pkg validate`.

CI holds the two hosts together: pulzr_host's own tests ported one for one
(`package-host/tests/host.rs`), then every worked package and template in the
SDK built, run through both, and compared case by case
(`package-host/conformance/`).

## From Python

`pulzr_package_host` is this host as a Python package (`package-host/python`,
a PyO3 abi3 wheel built by maturin), with pulzr_host's names, so a Python
service that runs packages moves to this runtime by changing an import:

```python
import pulzr_package_host as pulzr_host

host = pulzr_host.Host(max_fuel=100_000_000)
module = host.load(wasm, manifest_module, name='acme-gateway 1.0.0')
instance = module.instance('org-a/acme-gateway', state=store, cache=cache)
answer = instance.call(event, credentials={'api_key': '...'})
rows = host.usage.drain()
```

A service's own `StateStore` and `Cache` subclasses, a requests `session`
and its clocks are called from the host as pulzr_host calls them. A
`MemoryState`, and an instance given no state, cache or session, stay in
Rust. A call runs with the GIL released. The host's log goes to the
`pulzr_host` logger. CI runs pulzr_host's own tests against it under
pulzr_host's name, compares its answers with pulzr_host's on every SDK
package, and measures what each costs a service in memory.

## Login recipes

An integration package's manifest may carry `login`: how to sign in to a
device's own web UI. `pulzr_package_host::login` runs them, so every
forwarder signs in the same way: `login::run(recipe, module, credentials,
origin, transport)` gives a `Session` (cookies and headers) to keep
server-side and replay with `Session::apply`, and `login::expired` says when a
proxied answer means signing in again. The forwarder brings the HTTP to the
device (`login::Transport`). A `wasm` recipe's module never holds a
credential: its requests name them as placeholders, filled in here. Read a
manifest's recipes with `Recipe::all`, which learns from its `credentials`
which are secret (`writeOnly`, `format: password`; every one when none is
marked): those, and what every function but a digest makes of them, are kept
out of a session, a module's view of the device and a rendered path. Poll
`login::run` for a `wasm` recipe from `spawn_blocking`: the module runs on the
polling thread. When the forwarder closes a session, `login::logout_request`
gives the recipe's `logout`, if it has one, rendered from the values its
steps captured (`Session.vars`) and carrying the session. `login::rotate` runs a form
recipe's `rotate` steps in a session with a new password the caller made
(`{{credential.new_password}}`); the caller then signs in with it, and the
recipe's check, to prove it took. Roll back on any error from `login::rotate`, not
only a failed check: the device may already have taken the new password. A
`LoginError` whose `device_failed()` is true is a 5xx that a step or the check
did not expect: the device broke, not the login. Keep the login, tell the user
the device failed rather than that it refused, and in a rotation count the device
unreachable (and still roll back). A telnet
recipe is run on the forwarder's own session: `login::telnet_plan` gives the
prompts to wait for and the user and password to send, and
`login::ends_with_prompt` and `login::holds` match them as literal text. An
`http` or `inject` recipe makes no session: the forwarder keeps the login for
the session's life and uses it on each request. For `http`,
`login::challenge` reads the device's `WWW-Authenticate` (Digest when
offered, else Basic), `login::challenge_answer` makes the Authorization, as
requests' `HTTPDigestAuth` makes it, and `login::stale` says a second 401 only
wants the new nonce. For `inject`, `login::inject_body`, `inject_query` and
`inject_cookie` put the login into a request, `inject_answer` makes the
device's answer show the page's stand-in username, and `inject_refused` says
a short answer is the login refused. `login::render_template` fills a
template in, with `latin1:`, `utf8:`, `md5:`, `hex:`, `alnum:` and
`des-ecb:<key>:` beside the older functions. The recipe format is the SDK's
([integration packages](https://oss.pulzr.net/pulzr-package-sdk/integration-package.html)).
