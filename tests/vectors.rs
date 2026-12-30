//! Every host call against its standard's own test vectors (rule 4 of the
//! codec API, src/host.rs).

use pulzr_codec::host::{aead, base64, cipher, crc, hash, hmac, pb, xml};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s.replace(' ', "")).unwrap()
}

#[test]
fn md5_rfc1321() {
    // RFC 1321 A.5, the test suite.
    for (m, d) in [
        ("", "d41d8cd98f00b204e9800998ecf8427e"),
        ("a", "0cc175b9c0f1b6a831c399e269772661"),
        ("abc", "900150983cd24fb0d6963f7d28e17f72"),
        ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        (
            "abcdefghijklmnopqrstuvwxyz",
            "c3fcd3d76192e4007dfb496cca67e13b",
        ),
        (
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "d174ab98d277d9f5a5611c2c9f419d9f",
        ),
        (
            "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "57edf4a22be3c955ac49da2e2107b67a",
        ),
    ] {
        assert_eq!(hex::encode(hash(1, m.as_bytes()).unwrap()), d, "{m}");
    }
}

#[test]
fn sha1_fips180() {
    // FIPS 180-2 appendix A.
    assert_eq!(
        hex::encode(hash(2, b"abc").unwrap()),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        hex::encode(
            hash(
                2,
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )
            .unwrap()
        ),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );
    assert_eq!(
        hex::encode(hash(2, &vec![b'a'; 1_000_000]).unwrap()),
        "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
    );
}

#[test]
fn sha256_fips180() {
    // FIPS 180-2 appendix B.
    assert_eq!(
        hex::encode(hash(3, b"abc").unwrap()),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex::encode(
            hash(
                3,
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )
            .unwrap()
        ),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert_eq!(
        hex::encode(hash(3, &vec![b'a'; 1_000_000]).unwrap()),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
    assert!(hash(4, b"abc").is_none(), "an algorithm the host lacks");
}

#[test]
fn hmac_sha256_rfc4231() {
    // RFC 4231 test cases 1, 2, 3 and 6 (a key longer than the block).
    for (key, data, mac) in [
        (
            vec![0x0b; 20],
            b"Hi There".to_vec(),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            b"Jefe".to_vec(),
            b"what do ya want for nothing?".to_vec(),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            vec![0xaa; 20],
            vec![0xdd; 50],
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        ),
        (
            vec![0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        ),
    ] {
        assert_eq!(hex::encode(hmac(3, &key, &data).unwrap()), mac);
    }
}

#[test]
fn aes_gcm_spec() {
    // McGrew and Viega, "The Galois/Counter Mode of Operation", test cases 2,
    // 4 (associated data, a partial block) and 16 (AES-256, the same).
    let tc2 = aead(1, 0, &[0; 16], &[0; 12], &[], &[0; 16]).unwrap();
    assert_eq!(
        hex::encode(&tc2),
        "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
    );
    assert_eq!(aead(1, 1, &[0; 16], &[0; 12], &[], &tc2).unwrap(), [0; 16]);
    let plain = h(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
        1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );
    let aad = h("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let nonce = h("cafebabefacedbaddecaf888");
    let tc4 = aead(
        1,
        0,
        &h("feffe9928665731c6d6a8f9467308308"),
        &nonce,
        &aad,
        &plain,
    )
    .unwrap();
    assert_eq!(
        hex::encode(&tc4),
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
        21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091\
        5bc94fbc3221a5db94fae95ae7121a47"
    );
    assert_eq!(
        aead(
            1,
            1,
            &h("feffe9928665731c6d6a8f9467308308"),
            &nonce,
            &aad,
            &tc4
        )
        .unwrap(),
        plain
    );
    let k256 = h("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    let tc16 = aead(1, 0, &k256, &nonce, &aad, &plain).unwrap();
    assert_eq!(
        hex::encode(&tc16[tc16.len() - 16..]),
        "76fc6ece0f4e1768cddf8853bb2d551b"
    );
    // A changed byte, wrong associated data or a wrong key does not open.
    let mut bad = tc4.clone();
    bad[0] ^= 1;
    assert!(
        aead(
            1,
            1,
            &h("feffe9928665731c6d6a8f9467308308"),
            &nonce,
            &aad,
            &bad
        )
        .is_none()
    );
    assert!(
        aead(
            1,
            1,
            &h("feffe9928665731c6d6a8f9467308308"),
            &nonce,
            &[],
            &tc4
        )
        .is_none()
    );
    assert!(aead(1, 1, &[0; 16], &nonce, &aad, &tc4).is_none());
    assert!(
        aead(1, 0, &[0; 16], &[0; 8], &[], b"x").is_none(),
        "a 12-byte nonce only"
    );
    assert!(
        aead(1, 0, &[0; 15], &[0; 12], &[], b"x").is_none(),
        "a key AES does not take"
    );
    assert!(aead(2, 0, &[0; 16], &[0; 12], &[], b"x").is_none());
}

#[test]
fn hmac_rfc2202() {
    // RFC 2202, test cases 1, 2, 3 and 6, for HMAC-MD5 and HMAC-SHA1.
    let cases: [(Vec<u8>, Vec<u8>, &str, &str); 4] = [
        (
            vec![0x0b; 16],
            b"Hi There".to_vec(),
            "9294727a3638bb1c13f48ef8158bfc9d",
            "",
        ),
        (
            b"Jefe".to_vec(),
            b"what do ya want for nothing?".to_vec(),
            "750c783e6ab0b503eaa86e310a5db738",
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
        ),
        (
            vec![0xaa; 16],
            vec![0xdd; 50],
            "56be34521d144c88dbb8c733f0e8b3f6",
            "",
        ),
        (
            vec![0xaa; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
            "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd",
            "aa4ae5e15272d00e95705637ce8a3b55ed402112",
        ),
    ];
    for (key, data, md5, sha1) in cases {
        assert_eq!(hex::encode(hmac(1, &key, &data).unwrap()), md5);
        if !sha1.is_empty() {
            assert_eq!(hex::encode(hmac(2, &key, &data).unwrap()), sha1);
        }
    }
    // RFC 2202 SHA-1 test case 1 uses a 20-byte key.
    assert_eq!(
        hex::encode(hmac(2, &[0x0b; 20], b"Hi There").unwrap()),
        "b617318655057264e28bc0b6fb378c8ef146be00"
    );
}

#[test]
fn aes_fips197_and_sp800_38a() {
    // FIPS-197 appendix C: AES-128, -192, -256 on one block (ECB, no padding).
    let p = h("00112233445566778899aabbccddeeff");
    for (k, c) in [
        (
            "000102030405060708090a0b0c0d0e0f",
            "69c4e0d86a7b0430d8cdb78070b4c55a",
        ),
        (
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "dda97ca4864cdfe06eaf70a0ec0d7191",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "8ea2b7ca516745bfeafc49904b496089",
        ),
    ] {
        let k = h(k);
        assert_eq!(hex::encode(cipher(3, 1, 0, &k, &[], &p).unwrap()), c);
        assert_eq!(cipher(3, 1, 1, &k, &[], &h(c)).unwrap(), p);
    }
    // SP 800-38A F.2.1 CBC-AES128.Encrypt and F.5.1 CTR-AES128.Encrypt, two blocks each.
    let key = h("2b7e151628aed2a6abf7158809cf4f3c");
    let plain = h("6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51");
    let cbc = cipher(
        3,
        2,
        0,
        &key,
        &h("000102030405060708090a0b0c0d0e0f"),
        &plain,
    )
    .unwrap();
    assert_eq!(
        hex::encode(&cbc),
        "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
    );
    assert_eq!(
        cipher(3, 2, 1, &key, &h("000102030405060708090a0b0c0d0e0f"), &cbc).unwrap(),
        plain
    );
    let ctr = cipher(
        3,
        3,
        0,
        &key,
        &h("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
        &plain,
    )
    .unwrap();
    assert_eq!(
        hex::encode(ctr),
        "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"
    );
    // PKCS#7 (RFC 5652 6.3): a full block of padding after a whole block.
    let padded = cipher(3, 1, 2, &key, &[], &p).unwrap();
    assert_eq!(padded.len(), 32);
    assert_eq!(cipher(3, 1, 3, &key, &[], &padded).unwrap(), p);
    assert!(
        cipher(3, 1, 0, &key, &[], b"short").is_none(),
        "no padding needs whole blocks"
    );
    assert!(
        cipher(3, 1, 0, &[0; 15], &[], &p).is_none(),
        "a key AES does not take"
    );
}

#[test]
fn des_and_3des() {
    // The DES validation example (FIPS 81's "Now is the time for all ").
    let k = h("0123456789abcdef");
    assert_eq!(
        hex::encode(cipher(1, 1, 0, &k, &[], b"Now is t").unwrap()),
        "3fa40e8a984d4815"
    );
    // FIPS 81 appendix C, CBC: IV 1234567890abcdef.
    let cbc = cipher(
        1,
        2,
        0,
        &k,
        &h("1234567890abcdef"),
        b"Now is the time for all ",
    )
    .unwrap();
    assert_eq!(
        hex::encode(&cbc),
        "e5c7cdde872bf27c43e934008c389c0f683788499a7c05f6"
    );
    // SP 800-67 rev. 1, the TDEA example's first block.
    let k3 = h("0123456789abcdef 23456789abcdef01 456789abcdef0123");
    assert_eq!(
        hex::encode(cipher(2, 1, 0, &k3, &[], b"The qufc").unwrap()),
        "a826fd8ce53b855f"
    );
    assert!(
        cipher(1, 3, 0, &k, &[0; 8], b"Now is t").is_none(),
        "CTR is AES's alone"
    );
}

#[test]
fn base64_rfc4648() {
    // RFC 4648 section 10.
    for (p, e) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64(0, p.as_bytes()).unwrap(), e.as_bytes());
        assert_eq!(base64(1, e.as_bytes()).unwrap(), p.as_bytes());
    }
    assert_eq!(
        base64(2, &[0xfb, 0xff]).unwrap(),
        b"-_8",
        "section 5, the URL alphabet"
    );
    assert_eq!(base64(3, b"-_8").unwrap(), [0xfb, 0xff]);
    assert!(base64(1, b"Zm9v!").is_none());
}

#[test]
fn crc_check_values() {
    // The reveng catalogue's check value: the CRC of "123456789".
    for (name, check) in [
        ("CRC-8/SMBUS", 0xf4),
        ("CRC-8/MAXIM-DOW", 0xa1),
        ("CRC-16/ARC", 0xbb3d),
        ("CRC-16/MODBUS", 0x4b37),
        ("CRC-16/XMODEM", 0x31c3),
        ("CRC-16/KERMIT", 0x2189),
        ("CRC-16/IBM-3740", 0x29b1),
        ("CRC-16/IBM-SDLC", 0x906e),
        ("CRC-32/ISO-HDLC", 0xcbf43926),
        ("CRC-32/ISCSI", 0xe3069283),
        ("CRC-32/MPEG-2", 0x0376e6e7),
    ] {
        assert_eq!(crc(name, b"123456789"), check, "{name}");
    }
    assert_eq!(crc("CRC-99/NONE", b""), -1);
}

#[test]
fn xml_tree() {
    // An ONVIF GetDeviceInformation answer, as the IP camera codec reads one.
    let doc = br#"<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope" xmlns:tds="http://www.onvif.org/ver10/device/wsdl">
  <SOAP-ENV:Body><tds:GetDeviceInformationResponse>
    <tds:Manufacturer>IPC &amp; Co</tds:Manufacturer><tds:Model><![CDATA[<IPC>]]></tds:Model>
    <tds:FirmwareVersion a="&lt;1&gt;" />
  </tds:GetDeviceInformationResponse></SOAP-ENV:Body></SOAP-ENV:Envelope>"#;
    let v: serde_json::Value = serde_json::from_slice(&xml(doc)).unwrap();
    let r = &v["children"][0]["children"][0];
    assert_eq!(v["local"], "Envelope");
    assert_eq!(r["local"], "GetDeviceInformationResponse");
    assert_eq!(r["children"][0]["text"], "IPC & Co");
    assert_eq!(r["children"][1]["text"], "<IPC>");
    assert_eq!(r["children"][2]["attrs"]["a"], "<1>");
    for bad in [&b"<a><b></a>"[..], b"<a>", b"", b"</a>"] {
        assert!(
            xml(bad).starts_with(b"!"),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
}

/// protobuf.dev, "Encoding": the guide's own examples (a varint, a string, a
/// submessage, a packed repeated field), with the schema as `.proto` sources.
fn encoding_guide() -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "t.proto": r#"syntax = "proto3"; package t;
            import "google/protobuf/timestamp.proto";
            message Test1 { int32 a = 1; }
            message Test2 { string b = 2; }
            message Test3 { Test1 c = 3; }
            message Test4 { string d = 4; repeated int32 e = 6; }
            message Big { int64 n = 1; bytes raw = 2; google.protobuf.Timestamp at = 3; }"#,
        "u.proto": r#"syntax = "proto3"; import "t.proto"; package u; message Wrap { t.Test2 two = 1; }"#,
    }))
    .unwrap()
}

#[test]
fn protobuf_encoding_guide() {
    let schema = &encoding_guide()[..];
    let run = |op, ty: &str, d: &[u8]| {
        let out = pb(op, schema, ty, d);
        assert_eq!(out.first(), Some(&0), "{}", String::from_utf8_lossy(&out));
        out[1..].to_vec()
    };
    for (ty, json, wire) in [
        ("t.Test1", r#"{"a":150}"#, "089601"),
        ("t.Test2", r#"{"b":"testing"}"#, "120774657374696e67"),
        ("t.Test3", r#"{"c":{"a":150}}"#, "1a03089601"),
        (
            "t.Test4",
            r#"{"d":"hello","e":[1,2,3]}"#,
            "220568656c6c6f3203010203",
        ),
        (
            "u.Wrap",
            r#"{"two":{"b":"testing"}}"#,
            "0a09120774657374696e67",
        ),
    ] {
        assert_eq!(hex::encode(run(0, ty, json.as_bytes())), wire, "{ty}");
        let back: serde_json::Value =
            serde_json::from_slice(&run(1, ty, &hex::decode(wire).unwrap())).unwrap();
        assert_eq!(
            back,
            serde_json::from_str::<serde_json::Value>(json).unwrap(),
            "{ty}"
        );
    }
    // The JSON mapping: 64-bit integers as strings, bytes as base64, a
    // well-known type in its own form, defaults left out.
    let big = run(
        0,
        "t.Big",
        br#"{"n":"9007199254740993","raw":"AQI=","at":"1970-01-01T00:00:01Z"}"#,
    );
    let v: serde_json::Value = serde_json::from_slice(&run(1, "t.Big", &big)).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"n": "9007199254740993", "raw": "AQI=", "at": "1970-01-01T00:00:01Z"})
    );
    assert_eq!(run(1, "t.Test1", b""), b"{}");
    // Unknown wire fields are dropped; unknown JSON fields refused.
    assert_eq!(
        run(1, "t.Test1", &hex::decode("0896011001").unwrap()),
        br#"{"a":150}"#
    );
    for (op, ty, d) in [
        (0, "t.Test1", &br#"{"zz":1}"#[..]),
        (0, "t.Test1", b"{"),
        (1, "t.Test1", b"\x08"),
        (0, "t.Nope", b"{}"),
        (2, "t.Test1", b""),
    ] {
        assert!(pb(op, schema, ty, d).starts_with(b"!"), "{op} {ty}");
    }
    assert!(pb(0, br#"{"x.proto": "message {"}"#, "x", b"{}").starts_with(b"!"));
    assert!(pb(0, b"\xff\xff", "x", b"{}").starts_with(b"!"));
}

#[test]
fn protobuf_descriptor_set() {
    // The same schema as a FileDescriptorSet, as gRPC reflection serves it.
    let mut c = protox::Compiler::with_file_resolver(protox::file::GoogleFileResolver::new());
    c.include_imports(true);
    c.open_file("google/protobuf/duration.proto").unwrap();
    let set = c.encode_file_descriptor_set();
    let out = pb(0, &set, "google.protobuf.Duration", br#""1.5s""#);
    assert_eq!(hex::encode(&out[1..]), "08011080cab5ee01");
}
