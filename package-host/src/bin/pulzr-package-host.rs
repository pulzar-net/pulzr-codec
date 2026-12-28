//! pulzr-package-host test [DIR] [--manifest FILE] [-v] [--dump FILE]
//!
//! A package's tests/*.jsonl through this host, as `pulzr-pkg test` runs them
//! through pulzr_host. Run in the package's directory, or name it.

use pulzr_package_host::runner::{self, Options};
use std::path::PathBuf;

/// The host's log lines on stderr, as Python's last-resort handler prints
/// pulzr_host's: warnings and worse, the message alone.
struct Stderr;

impl log::Log for Stderr {
    fn enabled(&self, m: &log::Metadata<'_>) -> bool {
        m.level() <= log::Level::Warn
    }
    fn log(&self, r: &log::Record<'_>) {
        if self.enabled(r.metadata()) {
            eprintln!("{}", r.args());
        }
    }
    fn flush(&self) {}
}

const USAGE: &str = "usage: pulzr-package-host test [DIR] [--manifest FILE] [-v] [--dump FILE]";

fn main() {
    let _ = log::set_logger(&Stderr).map(|()| log::set_max_level(log::LevelFilter::Warn));
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some("test") {
        eprintln!("{USAGE}");
        std::process::exit(2);
    }
    let mut opts = Options::default();
    let mut dir = PathBuf::from(".");
    while let Some(a) = args.next() {
        match a.as_str() {
            "-v" | "--verbose" => opts.verbose = true,
            "--manifest" => opts.manifest = args.next().map(PathBuf::from),
            "--dump" => opts.dump = args.next().map(PathBuf::from),
            _ if a.starts_with('-') => {
                eprintln!("{USAGE}");
                std::process::exit(2);
            }
            _ => dir = PathBuf::from(a),
        }
    }
    if let Err(e) = runner::run(&dir, &opts, &mut std::io::stdout()) {
        eprintln!("pulzr-package-host: {e}");
        std::process::exit(1);
    }
}
