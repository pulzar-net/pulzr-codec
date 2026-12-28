//! The SDK's worked native codec (pulzr-package-sdk `examples/sensor-codec`)
//! decodes its frame here as the platform decodes it. CI builds it for
//! wasm32 and names it in PULZR_SDK_SENSOR_CODEC; unset, there is nothing to
//! run.

use pulzr_codec::runtime::{Code, Kind, Outcome, Runtime};
use serde_json::Value;

fn decode(rt: &Runtime, wasm: &[u8], input: &str) -> Value {
    match rt.run(
        Kind::Customer,
        "decodeUplink",
        "sdk-sensor",
        Some(Code::Native(wasm)),
        input,
    ) {
        Outcome::Answer(a) => serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap(),
        Outcome::Missing => panic!("missing"),
    }
}

#[test]
fn the_sdk_sensor_codec_decodes_its_frame() {
    let Ok(path) = std::env::var("PULZR_SDK_SENSOR_CODEC") else {
        eprintln!("PULZR_SDK_SENSOR_CODEC is unset: nothing to run");
        return;
    };
    let wasm = std::fs::read(&path).unwrap();
    let engine = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/engine.wasm"))
        .expect("build engine.wasm first (README)");
    let rt = Runtime::new(&engine).unwrap();
    // 21.5 °C, 45 %RH, 3000 mV, and the CRC-8/SMBUS of the four.
    let out = decode(&rt, &wasm, r#"{"bytes":[0,215,90,150,92],"fPort":1}"#);
    let n = |k: &str| out["data"][k].as_f64();
    assert_eq!(
        (n("temperature"), n("humidity"), n("battery_mv")),
        (Some(21.5), Some(45.0), Some(3000.0)),
        "{out}"
    );
    let bad = decode(&rt, &wasm, r#"{"bytes":[0,215,90,150,93],"fPort":1}"#);
    assert!(
        bad["errors"][0]
            .as_str()
            .is_some_and(|e| e.contains("CRC mismatch")),
        "{bad}"
    );
}
