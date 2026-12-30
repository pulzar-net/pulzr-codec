// Evaluated once, before the snapshot. An expression: a function of the host
// bindings that installs `pulzr` and returns what the engine calls.
//
// `call` and `libCall` are the earlier runtime's two entry scripts, unchanged
// in what they do, so a codec sees the same
// input and its answer is serialized the same way. The intrinsics they use are
// captured here, so a codec that reassigns JSON or Date cannot change how its
// own answer is read.
(function (host, Buffer) {
  var parse = JSON.parse, stringify = JSON.stringify, DateCtor = Date, PromiseCtor = Promise;
  var isFin = isFinite, freeze = Object.freeze;
  var isView = ArrayBuffer.isView, AB = ArrayBuffer, isArray = Array.isArray;
  var clean = function (k, v) { return typeof v === 'number' && !isFin(v) ? undefined : v; };

  // quickjs-emscripten's dump, then the earlier runtime's describe().
  function describe(e) {
    if (e && typeof e === 'object') {
      var s = [e.name, e.message].filter(Boolean).join(': ');
      return s || 'error';
    }
    return String(e);
  }

  function call(name, json) {
    var fn = globalThis[name];
    if (typeof fn !== 'function') return '{"__missing":true}';
    var input = parse(json);
    if (typeof input.recvTime === 'string') input.recvTime = new DateCtor(input.recvTime);
    if (input.variables === undefined || input.variables === null) input.variables = {};
    emitted = null;
    var out = fn(input);
    out = merge(out);
    return stringify(out === undefined ? null : out, clean);
  }

  function libCall(name, json) {
    var fn = globalThis[name];
    globalThis.__out = undefined;
    if (typeof fn !== 'function') { globalThis.__out = '{"__missing":true}'; return; }
    var done = function (o) { o = merge(o); globalThis.__out = stringify(o === undefined ? null : o, clean); };
    var fail = function (e) {
      globalThis.__out = stringify({ __threw: e && e.message ? (e.name || 'Error') + ': ' + e.message : String(e) });
    };
    emitted = null;
    try { PromiseCtor.resolve(fn(parse(json))).then(done, fail); } catch (e) { fail(e); }
  }

  function waiting() {
    var p = globalThis.__codec_pending;
    return typeof p === 'function' ? stringify(p()) : '{"__stuck":true}';
  }

  function pbCall(op, schema, type, data) {
    if (typeof schema === 'string') schema = { 'schema.proto': schema };
    if (schema && typeof schema === 'object' && !isView(schema) && !(schema instanceof AB) && !isArray(schema)) {
      schema = stringify(schema);
    }
    var out = host.pb(op, schema, String(type), data);
    if (out[0] !== 0) throw new TypeError('protobuf: ' + host.utf8dec(out.subarray(1)));
    return out.subarray(1);
  }

  // pulzr.emit(): readings beside the returned `data`; the codec's own keys win.
  var emitted = null;
  function merge(out) {
    if (!emitted || !out || typeof out !== 'object') return out;
    var data = out.data && typeof out.data === 'object' ? out.data : {};
    for (var k in emitted) if (!(k in data)) data[k] = emitted[k];
    out.data = data;
    return out;
  }

  function need(v, what) {
    if (v === null || v === undefined) throw new TypeError(what);
    return v;
  }
  var HASH = { md5: 1, sha1: 2, sha256: 3 };
  var CIPHER = { des: 1, '3des': 2, aes: 3 };
  var MODE = { ecb: 1, cbc: 2, ctr: 3 };
  function alg(table, name, what) {
    var n = table[String(name).toLowerCase()];
    if (!n) throw new TypeError('unknown ' + what + ' ' + name);
    return n;
  }
  function crypt(decrypt) {
    return function (opts, data) {
      opts = need(opts, 'cipher options are required');
      var what = (decrypt ? 'decrypt' : 'encrypt') + ' failed: ';
      // GCM: the tag (16 bytes) follows the ciphertext, and a decrypt whose
      // tag does not match throws.
      if (String(opts.mode).toLowerCase() === 'gcm') {
        if (String(opts.alg || opts.algorithm).toLowerCase() !== 'aes') throw new TypeError('gcm is for aes');
        return need(host.aead(1, decrypt ? 1 : 0, opts.key, opts.iv, opts.aad === undefined ? [] : opts.aad, data),
          what + (decrypt ? 'bad key, nonce, associated data or tag' : 'bad key or nonce (12 bytes)'));
      }
      var flags = (decrypt ? 1 : 0) | (opts.padding === false ? 0 : 2);
      return need(host.cipher(alg(CIPHER, opts.alg || opts.algorithm, 'cipher'), alg(MODE, opts.mode || 'cbc', 'mode'),
        flags, opts.key, opts.iv === undefined ? [] : opts.iv, data), what + 'bad key, iv or padding');
    };
  }

  // The Pulzr codec API, version 1. Bytes are a Uint8Array, an Array of
  // numbers, an ArrayBuffer or a string (its UTF-8); results are Uint8Array.
  var pulzr = {
    version: 1,
    md5: function (d) { return host.hash(1, d); },
    sha1: function (d) { return host.hash(2, d); },
    sha256: function (d) { return host.hash(3, d); },
    hmac: function (name, key, d) { return host.hmac(alg(HASH, name, 'hash'), key, d); },
    encrypt: crypt(false),
    decrypt: crypt(true),
    base64: freeze({
      encode: function (d, url) { return host.b64enc(d, !!url); },
      decode: function (s, url) { return need(host.b64dec(s, !!url), 'invalid base64'); },
    }),
    utf8: freeze({
      encode: function (s) { return host.utf8enc(String(s)); },
      decode: function (d) { return host.utf8dec(d); },
    }),
    crc: function (name, d) {
      var v = host.crc(String(name), d);
      if (v < 0) throw new TypeError('unknown crc ' + name);
      return v;
    },
    xml: function (text) {
      var t = host.xml(text);
      if (t.charAt(0) === '!') throw new SyntaxError('XML: ' + t.slice(1));
      return parse(t);
    },
    // A schema is a FileDescriptorSet (Uint8Array), one .proto's source, or
    // {name: source} for several; the host compiles it once per distinct one.
    pb: freeze({
      encode: function (schema, type, value) { return pbCall(0, schema, type, stringify(value)); },
      decode: function (schema, type, b) { return parse(host.utf8dec(pbCall(1, schema, type, b))); },
    }),
    emit: function (key, value) {
      if (!emitted) emitted = {};
      emitted[String(key)] = value;
    },
  };
  Object.defineProperty(globalThis, 'pulzr', { value: freeze(pulzr), writable: true, configurable: true });

  return {
    call: call, libCall: libCall, waiting: waiting, describe: describe,
    buffer: function () { globalThis.Buffer = Buffer; },
  };
})
