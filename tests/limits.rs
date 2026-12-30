//! A codec that loops, allocates without end, recurses, throws or traps is
//! stopped and reported as the earlier runtime reported it, and nothing else is
//! touched: not another codec, not a call running beside it.

use pulzr_codec::runtime::{Code, Kind, Outcome, Runtime};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

fn rt() -> Arc<Runtime> {
    static RT: OnceLock<Arc<Runtime>> = OnceLock::new();
    RT.get_or_init(|| {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/engine.wasm");
        Arc::new(
            Runtime::new(&std::fs::read(path).expect("build engine.wasm first (README)")).unwrap(),
        )
    })
    .clone()
}

fn call(kind: Kind, hash: &str, code: Code<'_>, input: &str) -> serde_json::Value {
    let fname = if hash.starts_with("enc") {
        "encodeDownlink"
    } else {
        "decodeUplink"
    };
    match rt().run(kind, fname, hash, Some(code), input) {
        Outcome::Answer(a) => serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap(),
        Outcome::Missing => serde_json::json!("missing"),
    }
}

fn js(hash: &str, src: &str) -> serde_json::Value {
    call(
        Kind::Customer,
        hash,
        Code::Js(src),
        r#"{"bytes":[1,2],"fPort":1}"#,
    )
}

fn error(v: &serde_json::Value) -> String {
    v["errors"][0].as_str().unwrap_or("").to_string()
}

#[test]
fn a_loop_is_stopped_at_the_deadline() {
    // Not the engine's compile, which is the first test's to pay.
    rt();
    let t = Instant::now();
    assert_eq!(
        error(&js("loop", "function decodeUplink(){ for(;;){} }")),
        "decoder exceeded 50 ms"
    );
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "{:?}",
        t.elapsed()
    );
}

#[test]
fn catastrophic_backtracking_is_stopped_in_the_engine() {
    // the earlier runtime could only kill its worker for this one.
    rt();
    let t = Instant::now();
    let v = js(
        "regex",
        r#"function decodeUplink(){ /(a+)+b/.test("a".repeat(40)); return {data:{}} }"#,
    );
    assert_eq!(error(&v), "decoder exceeded 50 ms");
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "{:?}",
        t.elapsed()
    );
}

#[test]
fn allocation_hits_the_memory_cap() {
    // 1 MB buffers: filling arrays element by element took past the 50 ms
    // deadline on CI's runner before it reached 16 MB.
    let v = js(
        "alloc",
        "function decodeUplink(){ var a=[]; for(;;) a.push(new ArrayBuffer(1<<20)); }",
    );
    assert_eq!(error(&v), "decoder exceeded 16 MB");
    let v = js(
        "string",
        r#"function decodeUplink(){ return {data: "x".repeat(1<<30)} }"#,
    );
    assert_eq!(v["errors"].as_array().unwrap().len(), 1, "{v}");
}

#[test]
fn recursion_is_an_error() {
    let v = js(
        "rec",
        "function f(){ return f()+1 } function decodeUplink(){ return {data:{v:f()}} }",
    );
    assert_eq!(error(&v), "decoder threw: InternalError: stack overflow");
    // Deep but finite recursion still works: the earlier runtime's 512 KB stack
    // took 2,500 frames of this.
    let v = js(
        "deep",
        "function f(n){ return n ? 1 + f(n-1) : 0 } function decodeUplink(){ return {data:{v:f(2500)}} }",
    );
    assert_eq!(v["data"]["v"], 2500, "{v}");
}

#[test]
fn a_throw_is_an_error_and_the_next_call_is_fresh() {
    let src = r#"var n = 0; function decodeUplink(i){ n++; if (i.bytes[0] === 9) throw new Error("boom"); return {data:{n:n}} }"#;
    let bad = call(Kind::Customer, "throws", Code::Js(src), r#"{"bytes":[9]}"#);
    assert_eq!(error(&bad), "decoder threw: Error: boom");
    // The instance that threw was dropped, as the earlier runtime dropped the runtime.
    let good = call(Kind::Customer, "throws", Code::Js(src), r#"{"bytes":[1]}"#);
    assert_eq!(good["data"]["n"], 1);
}

#[test]
fn a_misbehaving_codec_touches_nothing_else() {
    let rt = rt();
    let spinners: Vec<_> = (0..4)
        .map(|i| {
            let rt = rt.clone();
            std::thread::spawn(move || {
                for _ in 0..5 {
                    rt.run(
                        Kind::Customer,
                        "decodeUplink",
                        &format!("spin{i}"),
                        Some(Code::Js("function decodeUplink(){ for(;;){} }")),
                        "{}",
                    );
                }
            })
        })
        .collect();
    let t = Instant::now();
    for k in 0..50 {
        let v = js(
            "calm",
            &format!("function decodeUplink(){{ return {{data:{{k:{k}}}}} }}"),
        );
        assert_eq!(v["data"]["k"], k);
    }
    assert!(
        t.elapsed() < Duration::from_millis(1500),
        "{:?}",
        t.elapsed()
    );
    for s in spinners {
        s.join().unwrap();
    }
}

#[test]
fn library_codecs_keep_their_own_limits() {
    rt();
    let t = Instant::now();
    let v = call(
        Kind::Library,
        "lib-loop",
        Code::Js("globalThis.decodeUplink = function () { for (;;) {} }"),
        "{}",
    );
    assert_eq!(error(&v), "codec exceeded 1000 ms");
    assert!(t.elapsed() < Duration::from_millis(2000));
    let v = call(
        Kind::Library,
        "lib-stuck",
        Code::Js("globalThis.decodeUplink = function () { return new Promise(function () {}) }"),
        "{}",
    );
    assert_eq!(
        error(&v),
        "decodeUplink never settled and the codec says nothing about why"
    );
}

#[test]
fn the_codec_api_from_js() {
    let src = r#"function decodeUplink(i) {
      var key = [0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef];
      var hex = function (b) { return Array.prototype.map.call(b, function (x) { return (x < 16 ? "0" : "") + x.toString(16) }).join("") };
      pulzr.emit("emitted", 1);
      return { data: {
        sha1: hex(pulzr.sha1("abc")), md5: hex(pulzr.md5("")),
        hmac: hex(pulzr.hmac("md5", "Jefe", "what do ya want for nothing?")),
        des: hex(pulzr.encrypt({alg: "des", mode: "ecb", key: key, padding: false}, "Now is t")),
        back: String.fromCharCode.apply(null, pulzr.decrypt({alg: "des", mode: "ecb", key: key, padding: false},
          pulzr.encrypt({alg: "des", mode: "ecb", key: key, padding: false}, "Now is t"))),
        b64: pulzr.base64.encode("foobar"), unb64: hex(pulzr.base64.decode("Zm9v")),
        crc: pulzr.crc("CRC-16/MODBUS", "123456789"),
        xml: pulzr.xml("<a x='1'><b>hi</b></a>").children[0].text,
        sha256: hex(pulzr.sha256("abc")),
        hmac256: hex(pulzr.hmac("sha256", "Jefe", "what do ya want for nothing?")),
        gcm: hex(pulzr.encrypt({alg: "aes", mode: "gcm", key: new Uint8Array(16), iv: new Uint8Array(12)}, new Uint8Array(16))),
        ungcm: hex(pulzr.decrypt({alg: "aes", mode: "gcm", key: new Uint8Array(16), iv: new Uint8Array(12), aad: "x"},
          pulzr.encrypt({alg: "aes", mode: "gcm", key: new Uint8Array(16), iv: new Uint8Array(12), aad: "x"}, "hi"))),
        text: pulzr.utf8.decode(pulzr.utf8.encode("é€😀")), bad8: pulzr.utf8.decode([0xff, 0x41]),
        version: pulzr.version,
        pb: hex(pulzr.pb.encode("syntax = 'proto3'; message T { int32 a = 1; string b = 2; }", "T", {a: 150, b: "hi"})),
        unpb: pulzr.pb.decode({"t.proto": "syntax = 'proto3'; package p; message T { int32 a = 1; }"}, "p.T", [0x08, 0x96, 0x01]).a,
        badpb: (function () { try { pulzr.pb.decode("syntax = 'proto3'; message T {}", "Nope", []); } catch (e) { return e.message; } })(),
      } };
    }"#;
    let v = js("api", src);
    let d = &v["data"];
    assert_eq!(d["sha1"], "a9993e364706816aba3e25717850c26c9cd0d89d", "{v}");
    assert_eq!(d["md5"], "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(d["hmac"], "750c783e6ab0b503eaa86e310a5db738");
    assert_eq!(d["des"], "3fa40e8a984d4815");
    assert_eq!(d["back"], "Now is t");
    assert_eq!(d["b64"], "Zm9vYmFy");
    assert_eq!(d["unb64"], "666f6f");
    assert_eq!(d["crc"], 0x4b37);
    assert_eq!(d["xml"], "hi");
    assert_eq!(d["pb"], "08960112026869");
    assert_eq!(d["unpb"], 150);
    assert_eq!(d["badpb"], "protobuf: no message Nope in the schema");
    assert_eq!(
        d["sha256"],
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        d["hmac256"],
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert_eq!(
        d["gcm"],
        "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
    );
    assert_eq!(d["ungcm"], "6869");
    assert_eq!(d["text"], "é€😀");
    assert_eq!(d["bad8"], "\u{fffd}A");
    assert_eq!(d["version"], 1);
    assert_eq!(d["emitted"], 1);
    let bad = js(
        "api-bad",
        r#"function decodeUplink(){ return {data:{v: pulzr.crc("CRC-99/NONE", "")}} }"#,
    );
    assert_eq!(
        error(&bad),
        "decoder threw: TypeError: unknown crc CRC-99/NONE"
    );
    let tag = js(
        "api-tag",
        r#"function decodeUplink(){ var c = {alg: "aes", mode: "gcm", key: new Uint8Array(16), iv: new Uint8Array(12)};
      var s = pulzr.encrypt(c, "hi"); s[0] ^= 1; return {data:{v: pulzr.decrypt(c, s)}} }"#,
    );
    assert_eq!(
        error(&tag),
        "decoder threw: TypeError: decrypt failed: bad key, nonce, associated data or tag"
    );
}

fn native(hash: &str, wat_src: &str) -> serde_json::Value {
    let wasm = wat::parse_str(wat_src).unwrap();
    call(
        Kind::Customer,
        hash,
        Code::Native(&wasm),
        r#"{"bytes":[1,2,3],"fPort":5}"#,
    )
}

const NATIVE_HEAD: &str = r#"(import "pulzr:codec/v1" "emit" (func $emit (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 1000)
  (data (i32.const 0) "port") (data (i32.const 8) "5")
  (func (export "pulzr_alloc") (param i32) (result i32) i32.const 1024)"#;

#[test]
fn native_codecs_are_held_to_the_same_limits() {
    let ok = native(
        "n-ok",
        &format!(
            r#"(module {NATIVE_HEAD}
      (func (export "pulzr_decode") (param i32 i32 i32) (result i32)
        (drop (call $emit (i32.const 0) (i32.const 4) (i32.const 8) (i32.const 1))) i32.const 0))"#
        ),
    );
    assert_eq!(ok["data"]["port"], 5, "{ok}");
    let looped = native(
        "n-loop",
        &format!(
            r#"(module {NATIVE_HEAD}
      (func (export "pulzr_decode") (param i32 i32 i32) (result i32) (loop $l (br $l)) i32.const 0))"#
        ),
    );
    assert_eq!(error(&looped), "decoder exceeded 50 ms");
    let grew = native(
        "n-grow",
        &format!(
            r#"(module {NATIVE_HEAD}
      (func (export "pulzr_decode") (param i32 i32 i32) (result i32)
        (loop $l (br_if $l (i32.ne (memory.grow (i32.const 16)) (i32.const -1)))) unreachable))"#
        ),
    );
    assert_eq!(error(&grew), "decoder exceeded 16 MB");
    let trapped = native(
        "n-trap",
        &format!(
            r#"(module {NATIVE_HEAD}
      (func (export "pulzr_decode") (param i32 i32 i32) (result i32) unreachable))"#
        ),
    );
    assert!(error(&trapped).starts_with("decoder failed: "), "{trapped}");
    let deep = native(
        "n-deep",
        &format!(
            r#"(module {NATIVE_HEAD}
      (func $f (param i32) (result i32) (call $f (i32.add (local.get 0) (i32.const 1))))
      (func (export "pulzr_decode") (param i32 i32 i32) (result i32) (call $f (i32.const 0))))"#
        ),
    );
    assert_eq!(error(&deep), "decoder threw: InternalError: stack overflow");
}

#[test]
fn a_native_codec_imports_only_the_api_version_it_names() {
    let other = native(
        "n-v2",
        r#"(module (import "pulzr:codec/v2" "hash" (func (param i32 i32 i32) (result i32)))
      (memory (export "memory") 1) (func (export "pulzr_alloc") (param i32) (result i32) i32.const 0))"#,
    );
    assert!(
        error(&other).contains("imports pulzr:codec/v2, which this runtime does not have"),
        "{other}"
    );
    let wasi = native(
        "n-wasi",
        r#"(module (import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1) (func (export "pulzr_alloc") (param i32) (result i32) i32.const 0))"#,
    );
    assert!(
        error(&wasi).contains("imports wasi_snapshot_preview1"),
        "{wasi}"
    );
    let unknown = native(
        "n-unknown",
        r#"(module (import "pulzr:codec/v1" "fetch" (func))
      (memory (export "memory") 1) (func (export "pulzr_alloc") (param i32) (result i32) i32.const 0))"#,
    );
    assert!(
        error(&unknown).contains("imports fetch from pulzr:codec/v1, which has no such call"),
        "{unknown}"
    );
}

#[test]
fn a_warm_codec_with_cyclic_garbage_keeps_running() {
    // QuickJS frees most garbage by reference count; cycles need its
    // collector. 2,000 calls of 80 KB cycles each is 160 MB of garbage
    // through a 16 MB instance.
    let src = "function decodeUplink(){ var a = {}, b = {a: a}; a.b = b; a.big = new Array(10000).fill(1); return {data:{}} }";
    for i in 0..2000 {
        let v = js("cycles", src);
        assert!(v["errors"].as_array().unwrap().is_empty(), "call {i}: {v}");
    }
}
