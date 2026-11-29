//! `pulzr-codec bench`: the measurements in README.md, "Performance".
//!
//!   bench latency <customer|library> <source.js> <input.json> <calls>
//!   bench throughput <source.js> <input.json> <seconds>
//!   bench memory <source.js> <input.json> <codecs>

use crate::runtime::{Code, Kind, Outcome, Runtime};
use std::time::{Duration, Instant};

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[((v.len() as f64 - 1.0) * p).round() as usize]
}

fn ok(o: Outcome) {
    if let Outcome::Answer(a) = o {
        let e = a
            .get("errors")
            .map(|e| e.get().to_string())
            .unwrap_or_default();
        assert!(e == "[]", "the codec failed: {e}");
    }
}

pub fn main(rt: &Runtime, args: &[String]) -> serde_json::Value {
    let read = |p: &str| std::fs::read_to_string(p).unwrap();
    match args[0].as_str() {
        "latency" => {
            let kind = if args[1] == "library" {
                Kind::Library
            } else {
                Kind::Customer
            };
            let (src, input, n): (String, String, usize) =
                (read(&args[2]), read(&args[3]), args[4].parse().unwrap());
            let lib = kind == Kind::Library;
            let code = |first: bool| (first || !lib).then(|| Code::Js(&src));
            let t = Instant::now();
            ok(rt.run(kind, "decodeUplink", "bench", code(true), &input));
            let cold = ms(t.elapsed());
            // From the snapshot and the cached artifact: no compile, a fresh instance.
            let mut evicted = Vec::new();
            for _ in 0..20 {
                rt.drop_warm();
                let t = Instant::now();
                ok(rt.run(kind, "decodeUplink", "bench", code(false), &input));
                evicted.push(ms(t.elapsed()));
            }
            let mut warm = Vec::new();
            for _ in 0..n {
                let t = Instant::now();
                ok(rt.run(kind, "decodeUplink", "bench", code(false), &input));
                warm.push(ms(t.elapsed()));
            }
            serde_json::json!({"coldMs": cold, "evictedP50Ms": pct(&mut evicted, 0.5),
                "warmP50Ms": pct(&mut warm, 0.5), "warmP99Ms": pct(&mut warm, 0.99)})
        }
        "throughput" => {
            let (src, input, secs): (String, String, f64) =
                (read(&args[1]), read(&args[2]), args[3].parse().unwrap());
            ok(rt.run(
                Kind::Customer,
                "decodeUplink",
                "bench",
                Some(Code::Js(&src)),
                &input,
            ));
            let (t, mut n) = (Instant::now(), 0u64);
            while t.elapsed().as_secs_f64() < secs {
                rt.run(
                    Kind::Customer,
                    "decodeUplink",
                    "bench",
                    Some(Code::Js(&src)),
                    &input,
                );
                n += 1;
            }
            serde_json::json!({"callsPerSecond": n as f64 / t.elapsed().as_secs_f64()})
        }
        "memory" => {
            let (src, input, n): (String, String, usize) =
                (read(&args[1]), read(&args[2]), args[3].parse().unwrap());
            // Distinct codecs: the same source with a different last line, so
            // none shares a cache entry, then each called once more, warm.
            let codecs: Vec<String> = (0..n).map(|i| format!("{src}\n// codec {i}\n")).collect();
            let mut times = Vec::new();
            for round in 0..2 {
                for (i, c) in codecs.iter().enumerate() {
                    let t = Instant::now();
                    ok(rt.run(
                        Kind::Customer,
                        "decodeUplink",
                        &format!("m{i}"),
                        Some(Code::Js(c)),
                        &input,
                    ));
                    if round == 1 {
                        times.push(ms(t.elapsed()));
                    }
                }
            }
            // Round two: each codec again, after all the others.
            serde_json::json!({"codecs": n, "stats": rt.stats(), "cycleP50Ms": pct(&mut times, 0.5), "cycleP99Ms": pct(&mut times, 0.99)})
        }
        other => panic!("no bench {other}"),
    }
}
