//! The Pulzr codec API, version 1: what a codec may ask of the host, as core
//! WASM imports in the module `pulzr:codec/v1`. The JS engine wraps them as the
//! `pulzr` global; a native codec imports them directly. Every call is pure
//! (bytes in, bytes out) or records into the call's own answer: none of them
//! reaches a file, a socket or a clock.
//!
//! What may be a host call (decided with the owner, 22 Nov 2026):
//! 1. Pure: deterministic, no I/O, no clock, no storage, no network. What
//!    touches the world stays an intent (ip.http, zigbee.zcl), so replay,
//!    audit and offline behavior keep working; state goes through memo.
//! 2. Well specified (a named algorithm or format) and expensive or bulky to
//!    do inside the sandbox. Conveniences belong in a library linked into the
//!    codec (the JS prelude, the Rust SDK), not here.
//! 3. Versioned: the import module names the version; a module importing one
//!    this host lacks, or a call v1 does not have, is refused. A call's
//!    behavior never changes in place: a new one is added.
//! 4. Every call has its standard's test vectors (tests/vectors.rs).
//!
//! Variable-length answers use one pattern: the call returns the answer's
//! length (or -1) and keeps the bytes; the guest allocates that much and calls
//! `take(dst)`.
//!
//!   hash(alg, data, len) -> n                   1 md5, 2 sha1, 3 sha256
//!   hmac(alg, key, key_len, data, len) -> n     the same algs
//!   aead(alg, flags, key, kl, nonce, nl, aad, al, data, len) -> n | -1
//!                                               alg 1 aes-gcm (128/192/256 by key), a 12-byte
//!                                               nonce, a 16-byte tag after the ciphertext;
//!                                               flags 1 decrypt (-1 when the tag does not match)
//!   cipher(alg, mode, flags, key, kl, iv, ivl, data, len) -> n | -1
//!                                               alg 1 des, 2 3des, 3 aes (128/192/256 by key)
//!                                               mode 1 ecb, 2 cbc, 3 ctr; flags 1 decrypt, 2 pkcs7
//!   base64(op, data, len) -> n | -1             0 encode, 1 decode, 2/3 the URL-safe alphabet
//!   crc(name, name_len, data, len) -> i64       the reveng name (CRC-16/MODBUS); -1 unknown
//!   xml(data, len) -> n                         JSON of the tree, or "!" and the error
//!   pb(op, schema, sl, type, tl, data, len) -> n  protobuf: 0 encode (JSON in), 1 decode
//!                                               (JSON out); a 0 byte then the answer, or "!"
//!                                               and the error
//!   emit(key, key_len, json, json_len) -> 0|-1  a reading (native codecs)
//!   log(level, msg, len)                        1 a warning, 2 an error (native codecs)
//!   take(dst)
//!
//! An algorithm's number is never reused for another: a new one (sha256,
//! 29 Nov 2026) is a new number, and a host without it answers -1, as for
//! any number it does not know.

use crate::limits::Limiter;
use wasmtime::Result;
use wasmtime::{Caller, Extern, Linker, Memory};

pub const MODULE: &str = "pulzr:codec/v1";
/// Every call v1 has. Adding one is a new entry; changing one is v2.
pub const CALLS: &[&str] = &[
    "hash", "hmac", "cipher", "aead", "base64", "crc", "xml", "pb", "emit", "log", "take",
];

/// The largest input a host call takes; past it the call answers -1. Inputs
/// are bounded by the codec's own memory anyway; this bounds host time.
const MAX_INPUT: usize = 8 << 20;

pub struct State {
    pub ret: Vec<u8>,
    pub readings: serde_json::Map<String, serde_json::Value>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
    pub limiter: Limiter,
    pub wasi: Option<wasmtime_wasi::p1::WasiP1Ctx>,
}

impl State {
    pub fn new(memory_cap: usize, wasi: bool) -> Self {
        State {
            ret: Vec::new(),
            readings: Default::default(),
            warnings: Vec::new(),
            errors: Vec::new(),
            limiter: Limiter::new(memory_cap),
            // No preopens, no environment, no arguments, no stdio: Rust's std
            // and wasi-libc link against WASI, and the clock and randomness
            // (Date, Math.random) are all the engine uses of it.
            wasi: wasi.then(|| wasmtime_wasi::WasiCtxBuilder::new().build_p1()),
        }
    }
}

fn memory(caller: &mut Caller<'_, State>) -> Option<Memory> {
    match caller.get_export("memory") {
        Some(Extern::Memory(m)) => Some(m),
        _ => None,
    }
}

fn read(caller: &mut Caller<'_, State>, ptr: u32, len: u32) -> Option<Vec<u8>> {
    if len as usize > MAX_INPUT {
        return None;
    }
    let m = memory(caller)?;
    let data = m.data(&caller);
    data.get(ptr as usize..(ptr as usize).checked_add(len as usize)?)
        .map(|s| s.to_vec())
}

fn answer(caller: &mut Caller<'_, State>, out: Option<Vec<u8>>) -> i32 {
    match out {
        Some(v) if v.len() <= i32::MAX as usize => {
            let n = v.len() as i32;
            caller.data_mut().ret = v;
            n
        }
        _ => -1,
    }
}

pub fn hash(alg: i32, data: &[u8]) -> Option<Vec<u8>> {
    use sha1::Digest;
    Some(match alg {
        1 => md5::Md5::digest(data).to_vec(),
        2 => sha1::Sha1::digest(data).to_vec(),
        3 => sha2::Sha256::digest(data).to_vec(),
        _ => return None,
    })
}

pub fn hmac(alg: i32, key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    use hmac::{Hmac, Mac};
    fn run<M: Mac + hmac::digest::KeyInit>(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut m = <M as hmac::digest::KeyInit>::new_from_slice(key).expect("HMAC takes any key");
        m.update(data);
        m.finalize().into_bytes().to_vec()
    }
    Some(match alg {
        1 => run::<Hmac<md5::Md5>>(key, data),
        2 => run::<Hmac<sha1::Sha1>>(key, data),
        3 => run::<Hmac<sha2::Sha256>>(key, data),
        _ => return None,
    })
}

pub fn cipher(
    alg: i32,
    mode: i32,
    flags: i32,
    key: &[u8],
    iv: &[u8],
    data: &[u8],
) -> Option<Vec<u8>> {
    use aes::cipher::{
        BlockDecryptMut, BlockEncryptMut, KeyInit, KeyIvInit, StreamCipher, block_padding,
    };
    let decrypt = flags & 1 != 0;
    let pkcs7 = flags & 2 != 0;

    macro_rules! block {
        ($c:ty) => {{
            // Without padding the data must be whole blocks: RustCrypto panics
            // on anything else, and a host call must never panic.
            if !pkcs7 && data.len() % <$c as aes::cipher::BlockSizeUser>::block_size() != 0 {
                return None;
            }
            match (mode, decrypt, pkcs7) {
                (1, false, true) => Some(
                    ecb::Encryptor::<$c>::new_from_slice(key)
                        .ok()?
                        .encrypt_padded_vec_mut::<block_padding::Pkcs7>(data),
                ),
                (1, false, false) => Some(
                    ecb::Encryptor::<$c>::new_from_slice(key)
                        .ok()?
                        .encrypt_padded_vec_mut::<block_padding::NoPadding>(data),
                ),
                (1, true, true) => ecb::Decryptor::<$c>::new_from_slice(key)
                    .ok()?
                    .decrypt_padded_vec_mut::<block_padding::Pkcs7>(data)
                    .ok(),
                (1, true, false) => ecb::Decryptor::<$c>::new_from_slice(key)
                    .ok()?
                    .decrypt_padded_vec_mut::<block_padding::NoPadding>(data)
                    .ok(),
                (2, false, true) => Some(
                    cbc::Encryptor::<$c>::new_from_slices(key, iv)
                        .ok()?
                        .encrypt_padded_vec_mut::<block_padding::Pkcs7>(data),
                ),
                (2, false, false) => Some(
                    cbc::Encryptor::<$c>::new_from_slices(key, iv)
                        .ok()?
                        .encrypt_padded_vec_mut::<block_padding::NoPadding>(data),
                ),
                (2, true, true) => cbc::Decryptor::<$c>::new_from_slices(key, iv)
                    .ok()?
                    .decrypt_padded_vec_mut::<block_padding::Pkcs7>(data)
                    .ok(),
                (2, true, false) => cbc::Decryptor::<$c>::new_from_slices(key, iv)
                    .ok()?
                    .decrypt_padded_vec_mut::<block_padding::NoPadding>(data)
                    .ok(),
                _ => None,
            }
        }};
    }
    // CTR is AES's alone: a 64-bit block has no 128-bit counter.
    macro_rules! ctr {
        ($c:ty) => {{
            let mut out = data.to_vec();
            ctr::Ctr128BE::<$c>::new_from_slices(key, iv)
                .ok()?
                .apply_keystream(&mut out);
            Some(out)
        }};
    }
    match (alg, key.len(), mode) {
        (3, 16, 3) => ctr!(aes::Aes128),
        (3, 24, 3) => ctr!(aes::Aes192),
        (3, 32, 3) => ctr!(aes::Aes256),
        (1, 8, _) => block!(des::Des),
        (2, 24, _) => block!(des::TdesEde3),
        (3, 16, _) => block!(aes::Aes128),
        (3, 24, _) => block!(aes::Aes192),
        (3, 32, _) => block!(aes::Aes256),
        _ => None,
    }
}

/// AES-GCM (SP 800-38D): the ciphertext and its 16-byte tag, or the plain
/// bytes when the tag matches.
pub fn aead(
    alg: i32,
    flags: i32,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    data: &[u8],
) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm, Nonce, aes::Aes192};
    if alg != 1 || nonce.len() != 12 {
        return None;
    }
    let (n, p) = (Nonce::from_slice(nonce), Payload { msg: data, aad });
    let decrypt = flags & 1 != 0;
    macro_rules! run {
        ($c:ty) => {{
            let c = <$c>::new_from_slice(key).ok()?;
            if decrypt {
                c.decrypt(n, p).ok()
            } else {
                c.encrypt(n, p).ok()
            }
        }};
    }
    match key.len() {
        16 => run!(Aes128Gcm),
        24 => run!(AesGcm<Aes192, aes_gcm::aead::consts::U12>),
        32 => run!(Aes256Gcm),
        _ => None,
    }
}

pub fn base64(op: i32, data: &[u8]) -> Option<Vec<u8>> {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    // Decoding forgives what Node's Buffer.from(s, 'base64') forgives:
    // whitespace, and padding or its absence.
    let strip = |d: &[u8]| -> Vec<u8> {
        d.iter()
            .copied()
            .filter(|c| !c.is_ascii_whitespace() && *c != b'=')
            .collect()
    };
    let lenient = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    let lenient_url = base64::engine::GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    match op {
        0 => Some(STANDARD.encode(data).into_bytes()),
        1 => lenient.decode(strip(data)).ok(),
        2 => Some(URL_SAFE_NO_PAD.encode(data).into_bytes()),
        3 => lenient_url.decode(strip(data)).ok(),
        _ => None,
    }
}

pub fn crc(name: &str, data: &[u8]) -> i64 {
    use crc::*;
    macro_rules! c {
        ($w:ty, $alg:expr) => {
            Crc::<$w>::new(&$alg).checksum(data) as i64
        };
    }
    match name.to_ascii_uppercase().as_str() {
        "CRC-8/SMBUS" | "CRC-8" => c!(u8, CRC_8_SMBUS),
        "CRC-8/MAXIM-DOW" | "CRC-8/MAXIM" => c!(u8, CRC_8_MAXIM_DOW),
        "CRC-16/ARC" | "CRC-16" => c!(u16, CRC_16_ARC),
        "CRC-16/MODBUS" => c!(u16, CRC_16_MODBUS),
        "CRC-16/XMODEM" => c!(u16, CRC_16_XMODEM),
        "CRC-16/KERMIT" => c!(u16, CRC_16_KERMIT),
        "CRC-16/IBM-3740" | "CRC-16/CCITT-FALSE" => c!(u16, CRC_16_IBM_3740),
        "CRC-16/IBM-SDLC" | "CRC-16/X-25" => c!(u16, CRC_16_IBM_SDLC),
        "CRC-32/ISO-HDLC" | "CRC-32" => c!(u32, CRC_32_ISO_HDLC),
        "CRC-32/ISCSI" | "CRC-32C" => c!(u32, CRC_32_ISCSI),
        "CRC-32/MPEG-2" => c!(u32, CRC_32_MPEG_2),
        _ => -1,
    }
}

/// An XML document as one JSON tree, for SOAP and ONVIF answers:
/// `{name, local, attrs, text, children}` per element, where `local` drops the
/// namespace prefix (`tds:GetDeviceInformationResponse` is
/// `GetDeviceInformationResponse`) and `text` is the element's own text,
/// entities unescaped and trimmed.
pub fn xml(data: &[u8]) -> Vec<u8> {
    use quick_xml::events::Event;
    use serde_json::{Map, Value, json};

    fn element(e: &quick_xml::events::BytesStart<'_>) -> std::result::Result<Value, String> {
        let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
        let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
        let mut attrs = Map::new();
        for a in e.attributes() {
            let a = a.map_err(|e| e.to_string())?;
            let v = a.unescape_value().map_err(|e| e.to_string())?.into_owned();
            attrs.insert(
                String::from_utf8_lossy(a.key.as_ref()).into_owned(),
                Value::String(v),
            );
        }
        Ok(json!({"name": name, "local": local, "attrs": attrs, "text": "", "children": []}))
    }
    fn push(stack: &mut [Value], el: Value) {
        if let Some(Value::Array(c)) = stack.last_mut().and_then(|p| p.get_mut("children")) {
            c.push(el);
        }
    }
    fn text(stack: &mut [Value], t: &str) {
        if let Some(Value::String(s)) = stack.last_mut().and_then(|p| p.get_mut("text")) {
            s.push_str(t);
        }
    }
    fn trim(v: &mut Value) {
        if let Some(Value::String(s)) = v.get_mut("text") {
            *s = s.trim().to_string();
        }
    }

    let run = || -> std::result::Result<Value, String> {
        let mut r = quick_xml::Reader::from_reader(data);
        let mut stack: Vec<Value> = vec![json!({"children": []})];
        let mut buf = Vec::new();
        loop {
            match r.read_event_into(&mut buf).map_err(|e| e.to_string())? {
                Event::Start(e) => stack.push(element(&e)?),
                Event::Empty(e) => push(&mut stack, element(&e)?),
                Event::End(_) => {
                    let mut el = stack.pop().ok_or("unbalanced")?;
                    if stack.is_empty() {
                        return Err("unbalanced end tag".into());
                    }
                    trim(&mut el);
                    push(&mut stack, el);
                }
                Event::Text(t) => {
                    let s = t.decode().map_err(|e| e.to_string())?;
                    let s = quick_xml::escape::unescape(&s).map_err(|e| e.to_string())?;
                    text(&mut stack, &s);
                }
                Event::GeneralRef(g) => {
                    let n = g.decode().map_err(|e| e.to_string())?;
                    let r = format!("&{n};");
                    let s = quick_xml::escape::unescape(&r).map_err(|e| e.to_string())?;
                    text(&mut stack, &s);
                }
                Event::CData(t) => text(&mut stack, &String::from_utf8_lossy(&t)),
                Event::Eof => break,
                _ => {}
            }
            buf.clear();
        }
        if stack.len() != 1 {
            return Err("unclosed element".into());
        }
        let root = stack.pop().unwrap();
        match root
            .get("children")
            .and_then(|c| c.as_array())
            .and_then(|c| c.first())
        {
            Some(el) => Ok(el.clone()),
            None => Err("no root element".into()),
        }
    };
    match run() {
        Ok(v) => serde_json::to_vec(&v).unwrap(),
        Err(e) => format!("!{e}").into_bytes(),
    }
}

/// Protocol Buffers, for devices whose API is gRPC or protobuf over HTTP:
/// a message to its binary wire form from the proto3 JSON mapping (op 0), or
/// back (op 1). Every field of the schema is known to the host, so a codec
/// carries only the `.proto` it was given, not an encoder.
///
/// `schema` is a FileDescriptorSet (`protoc --descriptor_set_out`, or what a
/// device's gRPC reflection serves), or a JSON object of `.proto` sources by
/// file name, imports among them and of Google's well-known types resolved.
/// A schema is compiled once and kept by its hash: a codec gives the same
/// one every call, and compiling a large one is most of the call.
///
/// The answer is a 0 byte and the bytes (op 0) or the JSON (op 1), or `!`
/// and why it failed. JSON is the canonical mapping both ways: lowerCamel
/// names (field names are taken too), 64-bit integers as strings, bytes as
/// base64, enums by name, default values left out; unknown JSON fields are
/// refused and unknown wire fields dropped.
pub fn pb(op: i32, schema: &[u8], ty: &str, data: &[u8]) -> Vec<u8> {
    use prost::Message;
    use prost_reflect::DynamicMessage;
    let run = || -> std::result::Result<Vec<u8>, String> {
        let pool = pb_pool(schema)?;
        let desc = pool
            .get_message_by_name(ty)
            .ok_or_else(|| format!("no message {ty} in the schema"))?;
        match op {
            0 => {
                let mut de = serde_json::Deserializer::from_slice(data);
                let msg = DynamicMessage::deserialize(desc, &mut de).map_err(|e| e.to_string())?;
                de.end().map_err(|e| e.to_string())?;
                Ok(msg.encode_to_vec())
            }
            1 => {
                let msg = DynamicMessage::decode(desc, data).map_err(|e| e.to_string())?;
                serde_json::to_vec(&msg).map_err(|e| e.to_string())
            }
            _ => Err(format!("unknown op {op}")),
        }
    };
    match run() {
        Ok(mut v) => {
            v.insert(0, 0);
            v
        }
        Err(e) => format!("!{e}").into_bytes(),
    }
}

fn pb_pool(schema: &[u8]) -> std::result::Result<prost_reflect::DescriptorPool, String> {
    use std::num::NonZeroUsize;
    use std::sync::{LazyLock, Mutex};
    // ponytail: one process-wide LRU of 32 schemas; per-tenant caps if one
    // org's codecs ever crowd out another's.
    static POOLS: LazyLock<Mutex<lru::LruCache<[u8; 32], prost_reflect::DescriptorPool>>> =
        LazyLock::new(|| Mutex::new(lru::LruCache::new(NonZeroUsize::new(32).unwrap())));
    let key = *blake3::hash(schema).as_bytes();
    if let Some(p) = POOLS.lock().unwrap().get(&key) {
        return Ok(p.clone());
    }
    let pool = if schema.first() == Some(&b'{') {
        let files: indexmap::IndexMap<String, String> =
            serde_json::from_slice(schema).map_err(|e| format!("schema: {e}"))?;
        compile_protos(&files)?
    } else {
        prost_reflect::DescriptorPool::decode(schema).map_err(|e| format!("schema: {e}"))?
    };
    POOLS.lock().unwrap().put(key, pool.clone());
    Ok(pool)
}

fn compile_protos(
    files: &indexmap::IndexMap<String, String>,
) -> std::result::Result<prost_reflect::DescriptorPool, String> {
    use protox::file::{ChainFileResolver, File, FileResolver, GoogleFileResolver};
    struct Sources(indexmap::IndexMap<String, String>);
    impl FileResolver for Sources {
        fn open_file(&self, name: &str) -> std::result::Result<File, protox::Error> {
            match self.0.get(name) {
                Some(src) => File::from_source(name, src),
                None => Err(protox::Error::file_not_found(name)),
            }
        }
    }
    if files.is_empty() {
        return Err("schema: no .proto files".into());
    }
    let mut chain = ChainFileResolver::new();
    chain.add(Sources(files.clone()));
    chain.add(GoogleFileResolver::new());
    let mut c = protox::Compiler::with_file_resolver(chain);
    c.include_imports(true);
    c.open_files(files.keys())
        .map_err(|e| format!("schema: {e}"))?;
    Ok(c.descriptor_pool())
}

pub fn add_to_linker(linker: &mut Linker<State>) -> Result<()> {
    linker.func_wrap(
        MODULE,
        "hash",
        |mut c: Caller<'_, State>, alg: i32, p: u32, l: u32| {
            let out = read(&mut c, p, l).and_then(|d| hash(alg, &d));
            answer(&mut c, out)
        },
    )?;
    linker.func_wrap(
        MODULE,
        "hmac",
        |mut c: Caller<'_, State>, alg: i32, kp: u32, kl: u32, p: u32, l: u32| {
            let out = match (read(&mut c, kp, kl), read(&mut c, p, l)) {
                (Some(k), Some(d)) => hmac(alg, &k, &d),
                _ => None,
            };
            answer(&mut c, out)
        },
    )?;
    linker.func_wrap(
        MODULE,
        "cipher",
        |mut c: Caller<'_, State>,
         alg: i32,
         mode: i32,
         flags: i32,
         kp: u32,
         kl: u32,
         ip: u32,
         il: u32,
         p: u32,
         l: u32| {
            let out = match (
                read(&mut c, kp, kl),
                read(&mut c, ip, il),
                read(&mut c, p, l),
            ) {
                (Some(k), Some(iv), Some(d)) => cipher(alg, mode, flags, &k, &iv, &d),
                _ => None,
            };
            answer(&mut c, out)
        },
    )?;
    linker.func_wrap(
        MODULE,
        "aead",
        |mut c: Caller<'_, State>,
         alg: i32,
         flags: i32,
         kp: u32,
         kl: u32,
         np: u32,
         nl: u32,
         ap: u32,
         al: u32,
         p: u32,
         l: u32| {
            let out = match (
                read(&mut c, kp, kl),
                read(&mut c, np, nl),
                read(&mut c, ap, al),
                read(&mut c, p, l),
            ) {
                (Some(k), Some(n), Some(a), Some(d)) => aead(alg, flags, &k, &n, &a, &d),
                _ => None,
            };
            answer(&mut c, out)
        },
    )?;
    linker.func_wrap(
        MODULE,
        "base64",
        |mut c: Caller<'_, State>, op: i32, p: u32, l: u32| {
            let out = read(&mut c, p, l).and_then(|d| base64(op, &d));
            answer(&mut c, out)
        },
    )?;
    linker.func_wrap(
        MODULE,
        "crc",
        |mut c: Caller<'_, State>, np: u32, nl: u32, p: u32, l: u32| -> i64 {
            match (read(&mut c, np, nl.min(64)), read(&mut c, p, l)) {
                (Some(n), Some(d)) => crc(&String::from_utf8_lossy(&n), &d),
                _ => -1,
            }
        },
    )?;
    linker.func_wrap(MODULE, "xml", |mut c: Caller<'_, State>, p: u32, l: u32| {
        let out = read(&mut c, p, l).map(|d| xml(&d));
        answer(&mut c, out)
    })?;
    linker.func_wrap(
        MODULE,
        "pb",
        |mut c: Caller<'_, State>, op: i32, sp: u32, sl: u32, tp: u32, tl: u32, p: u32, l: u32| {
            let out = match (
                read(&mut c, sp, sl),
                read(&mut c, tp, tl.min(512)),
                read(&mut c, p, l),
            ) {
                (Some(s), Some(t), Some(d)) => Some(pb(op, &s, &String::from_utf8_lossy(&t), &d)),
                _ => None,
            };
            answer(&mut c, out)
        },
    )?;
    linker.func_wrap(
        MODULE,
        "emit",
        |mut c: Caller<'_, State>, kp: u32, kl: u32, vp: u32, vl: u32| {
            let (Some(k), Some(v)) = (read(&mut c, kp, kl), read(&mut c, vp, vl)) else {
                return -1;
            };
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(&v) else {
                return -1;
            };
            c.data_mut()
                .readings
                .insert(String::from_utf8_lossy(&k).into_owned(), v);
            0
        },
    )?;
    linker.func_wrap(
        MODULE,
        "log",
        |mut c: Caller<'_, State>, level: i32, p: u32, l: u32| {
            let Some(m) = read(&mut c, p, l.min(4096)) else {
                return;
            };
            let m = String::from_utf8_lossy(&m).into_owned();
            let s = c.data_mut();
            if level >= 2 {
                s.errors.push(m)
            } else {
                s.warnings.push(m)
            }
        },
    )?;
    linker.func_wrap(
        MODULE,
        "take",
        |mut c: Caller<'_, State>, dst: u32| -> Result<()> {
            let ret = std::mem::take(&mut c.data_mut().ret);
            let m = memory(&mut c).ok_or_else(|| wasmtime::format_err!("no memory"))?;
            m.write(&mut c, dst as usize, &ret)?;
            Ok(())
        },
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answers() {
        assert_eq!(
            hex::encode(hash(2, b"abc").unwrap()),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex::encode(hash(1, b"").unwrap()),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(crc("CRC-16/MODBUS", b"123456789"), 0x4b37);
        assert_eq!(crc("CRC-32", b"123456789"), 0xcbf43926);
        assert_eq!(base64(1, b"aGk").unwrap(), b"hi");
        // FIPS-197 C.1
        let k = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let p = hex::decode("00112233445566778899aabbccddeeff").unwrap();
        let c = cipher(3, 1, 0, &k, &[], &p).unwrap();
        assert_eq!(hex::encode(&c), "69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(cipher(3, 1, 1, &k, &[], &c).unwrap(), p);
        // DES, the classic "Now is t" vector.
        let k = hex::decode("0123456789abcdef").unwrap();
        let c = cipher(1, 1, 0, &k, &[], b"Now is t").unwrap();
        assert_eq!(hex::encode(c), "3fa40e8a984d4815");
    }

    #[test]
    fn xml_tree() {
        let doc = br#"<?xml version="1.0"?><s:Envelope xmlns:s="x"><s:Body><tds:Model a="1">IPC &amp; co</tds:Model><e/></s:Body></s:Envelope>"#;
        let v: serde_json::Value = serde_json::from_slice(&xml(doc)).unwrap();
        assert_eq!(v["local"], "Envelope");
        assert_eq!(v["children"][0]["children"][0]["text"], "IPC & co");
        assert_eq!(v["children"][0]["children"][0]["attrs"]["a"], "1");
        assert_eq!(v["children"][0]["children"][1]["name"], "e");
        assert!(xml(b"<a><b></a>").starts_with(b"!"));
    }
}
