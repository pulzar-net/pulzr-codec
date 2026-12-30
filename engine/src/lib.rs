//! The JavaScript engine every JS codec runs in: QuickJS (quickjs-ng, through
//! Javy's `javy` crate and rquickjs) compiled to a plain core-WASM module for
//! wasm32-wasip1, with no emscripten glue.
//!
//! Wizer runs `wizer-initialize` once at build time: the runtime, the context,
//! the Buffer library and the entry functions are created then, and the
//! module is shipped with that heap as its data, so every instance starts
//! from it copy-on-write. A codec is a small module of its own that carries
//! its QuickJS bytecode and imports this one (see the host's `artifact.rs`).
//!
//! Why not javy-plugin-api's exports: they evaluate the source as an ES module
//! (`function.mjs`), which is strict and keeps `function decodeUplink` out of
//! the global object. TTN and ChirpStack codecs are sloppy-mode scripts that
//! define globals, so codecs are compiled and evaluated as global scripts here
//! (JS_Eval with COMPILE_ONLY, JS_WriteObject, JS_ReadObject, JS_EvalFunction).
//!
//! Exports (all integers are i32 on wasm32):
//!   pulzr_alloc(len) -> ptr            memory for the host to write into
//!   pulzr_compile(src, len, library) -> 0 | 1     bytecode, or the error
//!   pulzr_load(bc, len, flags, mem_limit) -> 0 | 1  evaluate a codec's top level
//!   pulzr_call(kind, name, len, json, len) -> 0 | 1 | 2
//!   pulzr_ret_ptr(), pulzr_ret_len()   the last answer's bytes
//!
//! Status 1 is an exception, described as the earlier runtime describes one; 2 (a
//! library call) means the answer is in `__out` or `__codec_pending()`, and is
//! already in the return buffer.

#![allow(static_mut_refs)]

use javy::quickjs::{self as q, qjs, Ctx, Function, Object, Persistent, TypedArray, Value};
use javy::{Config, Runtime};
use std::ffi::CString;

#[link(wasm_import_module = "pulzr:codec/v1")]
unsafe extern "C" {
    fn hash(alg: i32, data: *const u8, len: usize) -> i32;
    fn hmac(alg: i32, key: *const u8, key_len: usize, data: *const u8, len: usize) -> i32;
    fn cipher(alg: i32, mode: i32, flags: i32, key: *const u8, key_len: usize, iv: *const u8, iv_len: usize,
              data: *const u8, len: usize) -> i32;
    fn aead(alg: i32, flags: i32, key: *const u8, key_len: usize, nonce: *const u8, nonce_len: usize,
            aad: *const u8, aad_len: usize, data: *const u8, len: usize) -> i32;
    fn base64(op: i32, data: *const u8, len: usize) -> i32;
    fn crc(name: *const u8, name_len: usize, data: *const u8, len: usize) -> i64;
    fn xml(data: *const u8, len: usize) -> i32;
    fn pb(op: i32, schema: *const u8, schema_len: usize, ty: *const u8, ty_len: usize,
          data: *const u8, len: usize) -> i32;
    fn take(dst: *mut u8);
}

const PRELUDE: &str = include_str!("../js/prelude.js");
const BUFFER: &str = include_str!("../js/buffer.js");

static mut RUNTIME: Option<Runtime> = None;
static mut ENTRY: Option<Persistent<Object<'static>>> = None;
static mut RET: Vec<u8> = Vec::new();

fn ret(bytes: impl Into<Vec<u8>>) {
    unsafe { RET = bytes.into() }
}

fn runtime() -> &'static Runtime {
    unsafe { RUNTIME.as_ref().expect("engine not initialized") }
}

/// The answer of the host call that just returned `n` (a length, or <0).
fn taken(n: i32) -> Option<Vec<u8>> {
    if n < 0 {
        return None;
    }
    let mut v = vec![0u8; n as usize];
    unsafe { take(v.as_mut_ptr()) };
    Some(v)
}

/// A codec's bytes: a string's UTF-8, a typed array, an ArrayBuffer or an
/// Array of numbers (TTN's `bytes`).
fn bytes<'js>(ctx: &Ctx<'js>, v: &Value<'js>) -> q::Result<Vec<u8>> {
    if let Some(s) = v.as_string() {
        return Ok(s.to_string()?.into_bytes());
    }
    if let Some(obj) = v.as_object() {
        if let Some(ab) = obj.as_array_buffer() {
            return Ok(ab.as_bytes().unwrap_or_default().to_vec());
        }
        if let Ok(ta) = TypedArray::<u8>::from_object(obj.clone()) {
            return Ok(ta.as_bytes().unwrap_or_default().to_vec());
        }
        if let Some(arr) = obj.as_array() {
            let mut out = Vec::with_capacity(arr.len());
            for x in arr.iter::<f64>() {
                out.push(x? as i64 as u8);
            }
            return Ok(out);
        }
    }
    if v.is_undefined() || v.is_null() {
        return Ok(Vec::new());
    }
    Err(q::Exception::throw_type(ctx, "expected bytes: a Uint8Array, an Array of numbers or a string"))
}

fn u8array<'js>(ctx: &Ctx<'js>, v: Option<Vec<u8>>) -> q::Result<Value<'js>> {
    match v {
        Some(v) => Ok(TypedArray::<u8>::new(ctx.clone(), v)?.into_value()),
        None => Ok(Value::new_null(ctx.clone())),
    }
}

fn host<'js>(ctx: &Ctx<'js>) -> q::Result<Object<'js>> {
    let h = Object::new(ctx.clone())?;
    h.set("hash", Function::new(ctx.clone(), |ctx: Ctx<'js>, alg: i32, d: Value<'js>| {
        let d = bytes(&ctx, &d)?;
        u8array(&ctx, taken(unsafe { hash(alg, d.as_ptr(), d.len()) }))
    })?)?;
    h.set("hmac", Function::new(ctx.clone(), |ctx: Ctx<'js>, alg: i32, k: Value<'js>, d: Value<'js>| {
        let (k, d) = (bytes(&ctx, &k)?, bytes(&ctx, &d)?);
        u8array(&ctx, taken(unsafe { hmac(alg, k.as_ptr(), k.len(), d.as_ptr(), d.len()) }))
    })?)?;
    h.set("cipher", Function::new(ctx.clone(),
        |ctx: Ctx<'js>, alg: i32, mode: i32, flags: i32, k: Value<'js>, iv: Value<'js>, d: Value<'js>| {
            let (k, iv, d) = (bytes(&ctx, &k)?, bytes(&ctx, &iv)?, bytes(&ctx, &d)?);
            u8array(&ctx, taken(unsafe {
                cipher(alg, mode, flags, k.as_ptr(), k.len(), iv.as_ptr(), iv.len(), d.as_ptr(), d.len())
            }))
        })?)?;
    h.set("aead", Function::new(ctx.clone(),
        |ctx: Ctx<'js>, alg: i32, flags: i32, k: Value<'js>, n: Value<'js>, a: Value<'js>, d: Value<'js>| {
            let (k, n, a, d) = (bytes(&ctx, &k)?, bytes(&ctx, &n)?, bytes(&ctx, &a)?, bytes(&ctx, &d)?);
            u8array(&ctx, taken(unsafe {
                aead(alg, flags, k.as_ptr(), k.len(), n.as_ptr(), n.len(), a.as_ptr(), a.len(), d.as_ptr(), d.len())
            }))
        })?)?;
    h.set("b64enc", Function::new(ctx.clone(), |ctx: Ctx<'js>, d: Value<'js>, url: bool| {
        let d = bytes(&ctx, &d)?;
        let out = taken(unsafe { base64(if url { 2 } else { 0 }, d.as_ptr(), d.len()) }).unwrap_or_default();
        q::String::from_str(ctx.clone(), std::str::from_utf8(&out).unwrap_or(""))
    })?)?;
    h.set("b64dec", Function::new(ctx.clone(), |ctx: Ctx<'js>, s: Value<'js>, url: bool| {
        let s = bytes(&ctx, &s)?;
        u8array(&ctx, taken(unsafe { base64(if url { 3 } else { 1 }, s.as_ptr(), s.len()) }))
    })?)?;
    // UTF-8 in the engine itself (no host call): decoding a cloud answer's
    // bytes in JS was most of a call. Invalid sequences become U+FFFD, as
    // TextDecoder makes them.
    h.set("utf8dec", Function::new(ctx.clone(), |ctx: Ctx<'js>, d: Value<'js>| {
        let d = bytes(&ctx, &d)?;
        q::String::from_str(ctx.clone(), &String::from_utf8_lossy(&d))
    })?)?;
    h.set("utf8enc", Function::new(ctx.clone(), |ctx: Ctx<'js>, s: String| {
        u8array(&ctx, Some(s.into_bytes()))
    })?)?;
    h.set("crc", Function::new(ctx.clone(), |ctx: Ctx<'js>, name: String, d: Value<'js>| {
        let d = bytes(&ctx, &d)?;
        Ok::<f64, q::Error>(unsafe { crc(name.as_ptr(), name.len(), d.as_ptr(), d.len()) } as f64)
    })?)?;
    h.set("xml", Function::new(ctx.clone(), |ctx: Ctx<'js>, d: Value<'js>| {
        let d = bytes(&ctx, &d)?;
        let out = taken(unsafe { xml(d.as_ptr(), d.len()) }).unwrap_or_else(|| b"!XML too large".to_vec());
        q::String::from_str(ctx.clone(), &String::from_utf8_lossy(&out))
    })?)?;
    h.set("pb", Function::new(ctx.clone(), |ctx: Ctx<'js>, op: i32, s: Value<'js>, ty: String, d: Value<'js>| {
        let (s, d) = (bytes(&ctx, &s)?, bytes(&ctx, &d)?);
        let out = taken(unsafe { pb(op, s.as_ptr(), s.len(), ty.as_ptr(), ty.len(), d.as_ptr(), d.len()) })
            .unwrap_or_else(|| b"!protobuf input too large".to_vec());
        u8array(&ctx, Some(out))
    })?)?;
    Ok(h)
}

#[unsafe(export_name = "wizer-initialize")]
pub extern "C" fn initialize() {
    let mut config = Config::default();
    // quickjs-emscripten's context has WeakRef; Javy leaves it off by default.
    config.weak_ref(true);
    // Javy never collects cycles (a threshold of usize::MAX: its programs
    // run once). An instance here is kept warm across calls, so it collects
    // as QuickJS does by default, from 256 KB; without it a codec that leaves
    // a cycle each call ran out of its 16 MB after 260 calls.
    config.gc_threshold(256 * 1024);
    let rt = Runtime::new(config).expect("runtime");
    rt.context().with(|ctx| {
        let buffer: Value = ctx.eval(BUFFER).expect("Buffer");
        let make: Function = ctx.eval(PRELUDE).expect("prelude");
        let entry: Object = make.call((host(&ctx).expect("host"), buffer)).expect("entry");
        unsafe { ENTRY = Some(Persistent::save(&ctx, entry)) };
        ctx.run_gc();
    });
    unsafe { RUNTIME = Some(rt) };
}

#[unsafe(export_name = "pulzr_alloc")]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// Takes back a buffer from pulzr_alloc: every export frees its inputs.
fn owned(ptr: *const u8, len: usize) -> Vec<u8> {
    unsafe { Vec::from_raw_parts(ptr as *mut u8, len, len.max(1)) }
}

#[unsafe(export_name = "pulzr_ret_ptr")]
pub extern "C" fn ret_ptr() -> *const u8 {
    unsafe { RET.as_ptr() }
}

#[unsafe(export_name = "pulzr_ret_len")]
pub extern "C" fn ret_len() -> usize {
    unsafe { RET.len() }
}

fn entry<'js>(ctx: &Ctx<'js>) -> Object<'js> {
    unsafe { ENTRY.clone() }.expect("entry").restore(ctx).expect("entry")
}

/// The pending exception, as the earlier runtime's describe() words it.
fn exception(ctx: &Ctx<'_>) -> String {
    let e = ctx.catch();
    let describe: q::Result<Function> = entry(ctx).get("describe");
    match describe.and_then(|f| f.call::<_, String>((e,))) {
        Ok(s) => s,
        // Describing it ran out of memory too.
        Err(_) => "InternalError: out of memory".into(),
    }
}

fn raw(ctx: &Ctx<'_>) -> *mut qjs::JSContext {
    ctx.as_raw().as_ptr()
}

/// Compiles a codec's source as a global script, as the earlier runtime evaluated
/// it, to QuickJS bytecode.
#[unsafe(export_name = "pulzr_compile")]
pub extern "C" fn compile(src: *const u8, len: usize, library: i32) -> i32 {
    // JS_Eval needs a NUL after the source.
    let mut source = owned(src, len);
    source.push(0);
    let name = CString::new(if library != 0 { "codec.js" } else { "decoder.js" }).unwrap();
    runtime().context().with(|ctx| unsafe {
        let c = raw(&ctx);
        let flags = (qjs::JS_EVAL_TYPE_GLOBAL | qjs::JS_EVAL_FLAG_COMPILE_ONLY) as i32;
        let f = qjs::JS_Eval(c, source.as_ptr() as _, len as _, name.as_ptr(), flags);
        if qjs::JS_IsException(f) {
            ret(exception(&ctx));
            return 1;
        }
        let mut size: qjs::size_t = 0;
        let out = qjs::JS_WriteObject(c, &mut size, f, qjs::JS_WRITE_OBJ_BYTECODE as i32);
        qjs::JS_FreeValue(c, f);
        if out.is_null() {
            ret(exception(&ctx));
            return 1;
        }
        ret(std::slice::from_raw_parts(out, size as usize));
        qjs::js_free(c, out as _);
        0
    })
}

/// Evaluates a codec's top level from its bytecode. `flags` bit 0 gives it
/// Buffer (the earlier runtime gave Buffer only to a codec that names it), and
/// `mem_limit` is QuickJS's malloc limit, the earlier runtime's memoryBytes.
#[unsafe(export_name = "pulzr_load")]
pub extern "C" fn load(bc: *const u8, len: usize, flags: i32, mem_limit: usize) -> i32 {
    let rt = runtime();
    rt.context().with(|ctx| unsafe {
        let c = raw(&ctx);
        qjs::JS_SetMemoryLimit(qjs::JS_GetRuntime(c), mem_limit as _);
        if flags & 1 != 0 {
            let b: q::Result<Function> = entry(&ctx).get("buffer");
            if b.and_then(|f| f.call::<_, ()>(())).is_err() {
                ret(format!("Buffer failed to load: {}", exception(&ctx)));
                return 1;
            }
        }
        // JS_ReadObject copies what it reads, so the buffer goes at once.
        let bc = owned(bc, len);
        let f = qjs::JS_ReadObject(c, bc.as_ptr(), len as _, qjs::JS_READ_OBJ_BYTECODE as i32);
        drop(bc);
        if qjs::JS_IsException(f) {
            ret(exception(&ctx));
            return 1;
        }
        let v = qjs::JS_EvalFunction(c, f);
        if qjs::JS_IsException(v) {
            ret(exception(&ctx));
            return 1;
        }
        qjs::JS_FreeValue(c, v);
        0
    })
}

/// Calls `decodeUplink` or `encodeDownlink`. kind 0 is a customer codec
/// (synchronous, src/sandbox.js); kind 1 a library codec (src/library.js):
/// the job queue is drained, then `__out` or `__codec_pending()` answers.
#[unsafe(export_name = "pulzr_call")]
pub extern "C" fn call(kind: i32, name: *const u8, name_len: usize, json: *const u8, json_len: usize) -> i32 {
    let name = String::from_utf8_lossy(&owned(name, name_len)).into_owned();
    let json = String::from_utf8_lossy(&owned(json, json_len)).into_owned();
    runtime().context().with(|ctx| {
        let e = entry(&ctx);
        if kind == 0 {
            let f: Function = e.get("call").expect("call");
            return match f.call::<_, String>((name, json)) {
                Ok(s) => { ret(s); 0 }
                Err(_) => { ret(exception(&ctx)); 1 }
            };
        }
        let f: Function = e.get("libCall").expect("libCall");
        if f.call::<_, ()>((name, json)).is_err() {
            ret(exception(&ctx));
            return 1;
        }
        // the earlier runtime's runtime.executePendingJobs().
        let rt = unsafe { qjs::JS_GetRuntime(raw(&ctx)) };
        loop {
            let mut job_ctx = std::mem::MaybeUninit::<*mut qjs::JSContext>::uninit();
            let r = unsafe { qjs::JS_ExecutePendingJob(rt, job_ctx.as_mut_ptr()) };
            if r == 0 {
                break;
            }
            if r < 0 {
                ret(exception(&ctx));
                return 1;
            }
        }
        let out: Value = ctx.globals().get("__out").unwrap_or_else(|_| Value::new_undefined(ctx.clone()));
        if let Some(s) = out.as_string() {
            ret(s.to_string().unwrap_or_default());
            return 2;
        }
        let w: Function = e.get("waiting").expect("waiting");
        match w.call::<_, String>(()) {
            Ok(s) => { ret(s); 2 }
            Err(_) => { ret(exception(&ctx)); 1 }
        }
    })
}

/// QuickJS's own count of what it has allocated, for the host's stats.
#[unsafe(export_name = "pulzr_heap")]
pub extern "C" fn heap() -> usize {
    runtime().context().with(|ctx| unsafe {
        let mut u = std::mem::MaybeUninit::<qjs::JSMemoryUsage>::zeroed();
        qjs::JS_ComputeMemoryUsage(qjs::JS_GetRuntime(raw(&ctx)), u.as_mut_ptr());
        u.assume_init().malloc_size as usize
    })
}
