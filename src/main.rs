use anyhow::{Context, Result, bail};
use pulzr_codec::{runtime::Runtime, server};
use std::sync::Arc;

fn engine_path() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("PULZR_ENGINE") {
        return p.into();
    }
    let exe = std::env::current_exe().ok();
    let beside = exe
        .as_ref()
        .and_then(|e| e.parent())
        .map(|d| d.join("engine.wasm"));
    beside
        .filter(|p| p.exists())
        .unwrap_or_else(|| "engine.wasm".into())
}

fn wt(e: wasmtime::Error) -> anyhow::Error {
    anyhow::anyhow!("{e:#}")
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("wizer") if args.len() == 4 => {
            let wasm = std::fs::read(&args[2]).with_context(|| args[2].clone())?;
            std::fs::write(&args[3], pulzr_codec::wizer::initialize(&wasm).map_err(wt)?)?;
            Ok(())
        }
        // An ad-hoc call, for debugging, measuring and a codec's own test scripts:
        // run <customer|library> <fn> <source.js> <input.json>. The first
        // call's answer, whole, on stdout; each call's time on stderr.
        Some("run") if args.len() == 6 => {
            let rt = Runtime::new(&std::fs::read(engine_path())?).map_err(wt)?;
            let kind = if args[2] == "library" {
                pulzr_codec::runtime::Kind::Library
            } else {
                pulzr_codec::runtime::Kind::Customer
            };
            let src = std::fs::read_to_string(&args[4])?;
            let input = std::fs::read_to_string(&args[5])?;
            let n: usize = std::env::var("PULZR_LOOP")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(3);
            for i in 0..n {
                let t = std::time::Instant::now();
                // A library caller sends the source once, then the hash alone.
                let code = (i == 0 || kind == pulzr_codec::runtime::Kind::Customer)
                    .then(|| pulzr_codec::runtime::Code::Js(&src));
                let out = rt.run(kind, &args[3], "adhoc", code, &input);
                let text = match out {
                    pulzr_codec::runtime::Outcome::Answer(a) => serde_json::to_string(&a)?,
                    pulzr_codec::runtime::Outcome::Missing => "missing".into(),
                };
                eprintln!("call {i}: {:?}", t.elapsed());
                if i == 0 {
                    println!("{text}");
                }
            }
            Ok(())
        }
        // A package directory's codec with its libraries (README, "Libraries"):
        // bundle <dir> [name=path ...] prints it; test <dir> [name=path ...]
        // runs its examples/ through it.
        Some("bundle") if args.len() >= 3 => {
            let b = pulzr_codec::cli::bundle_dir(std::path::Path::new(&args[2]), &args[3..])?;
            eprintln!(
                "modules: {}",
                if b.modules.is_empty() {
                    "none".into()
                } else {
                    b.modules.join(", ")
                }
            );
            print!("{}", b.source);
            Ok(())
        }
        Some("test") if args.len() >= 3 => {
            let rt = Runtime::new(&std::fs::read(engine_path())?).map_err(wt)?;
            pulzr_codec::cli::test_dir(&rt, std::path::Path::new(&args[2]), &args[3..])
        }
        Some("bench") if args.len() > 3 => {
            let rt = Runtime::new(&std::fs::read(engine_path())?).map_err(wt)?;
            println!("{}", pulzr_codec::bench::main(&rt, &args[2..]));
            // Held open for whoever reads this process's resident memory.
            if std::env::var("PULZR_HOLD").is_ok() {
                let mut s = String::new();
                let _ = std::io::stdin().read_line(&mut s);
            }
            Ok(())
        }
        None | Some("serve") => serve(),
        // One build, as /build answers it: the image's smoke test, and a local check.
        Some("build") if args.len() == 3 => {
            let source = std::fs::read_to_string(&args[2])?;
            let out = tokio::runtime::Runtime::new()?
                .block_on(pulzr_codec::build::Builder::from_env().build(&source));
            let ok = out.get("wasm").is_some();
            println!(
                "{}",
                if ok {
                    format!("ok: {} bytes", out["bytes"])
                } else {
                    serde_json::to_string_pretty(&out)?
                }
            );
            if !ok {
                std::process::exit(1)
            }
            Ok(())
        }
        // The Rust editor's compiler, in its own image (Dockerfile, target builder).
        Some("build-serve") => {
            let b = Arc::new(pulzr_codec::build::Builder::from_env());
            let open = b.auth.mode == pulzr_codec::auth::Mode::None;
            listen(
                5700,
                axum::Router::new().fallback(move |req| pulzr_codec::build::handle(b.clone(), req)),
                open,
            )
        }
        _ => bail!(
            "usage: pulzr-codec [serve] | build-serve | bundle <package-dir> [lib=path ...] | test <package-dir> [lib=path ...] | run <customer|library> <fn> <source.js> <input.json> | wizer <engine.wasm> <out.wasm>"
        ),
    }
}

fn serve() -> Result<()> {
    let path = engine_path();
    let wasm = std::fs::read(&path)
        .with_context(|| format!("reading the JS engine at {}", path.display()))?;
    let rt = Arc::new(Runtime::new(&wasm).map_err(wt)?);
    let app = Arc::new(server::App::new(rt));
    let open = app.auth.mode == pulzr_codec::auth::Mode::None;
    listen(
        5600,
        axum::Router::new().fallback(move |req| server::handle(app.clone(), req)),
        open,
    )
}

/// Serves `router` on PORT. Without auth (PULZR_CODEC_AUTH=none) it binds
/// 127.0.0.1 unless BIND names another address: a service that checks no
/// token answers only its own machine unless someone says otherwise.
fn listen(default_port: u16, router: axum::Router, open: bool) -> Result<()> {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(default_port);
    let bind = std::env::var("BIND")
        .unwrap_or_else(|_| if open { "127.0.0.1" } else { "0.0.0.0" }.to_string());
    if open {
        eprintln!("pulzr-codec: PULZR_CODEC_AUTH=none, no token is checked; serving {bind}:{port}");
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        // Codecs run on the blocking threads; deep recursion in one is caught
        // by wasmtime's stack limit, which must sit well inside this.
        .thread_stack_size(16 << 20)
        .build()?
        .block_on(async move {
            let listener = tokio::net::TcpListener::bind((bind.as_str(), port)).await?;
            println!("pulzr-codec on {bind}:{port}");
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await?;
            Ok(())
        })
}
