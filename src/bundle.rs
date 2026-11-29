//! Codec libraries (README, "Libraries").
//!
//! A package names the libraries its codec uses in `device.json`
//! (`"libraries": {"tuya": {"repo": "owner/name", "ref": "v1.0.0"}}`), and the
//! codec takes a library's modules with `require('tuya/plug')`. A library is a
//! repository with `pulzr-library.json` at its root:
//!
//! ```json
//! {"name": "tuya", "modules": {"protocol": "lib/protocol.js", "plug": "lib/plug.js"}}
//! ```
//!
//! Bundling puts the modules the codec requires, and the modules those
//! require, ahead of the codec, each in a function of its own, and nothing
//! else: a codec for a plug carries the plug module and the protocol under it,
//! not the light or the cloud sign-in. The result is one plain script, so the
//! runtime runs it as it runs any codec; nothing about libraries reaches the
//! engine.
//!
//! A module is CommonJS-shaped (`module.exports`, `exports`, `require`) and
//! names other modules by their full id, `<library>/<module>`, its own
//! library's included. Only literal ids are followed: `require(name)` with a
//! variable is not a dependency and fails when called, so the bundle is always
//! exactly what the source says.
//!
//! Fetching a library is not here: the caller hands over its manifest and its
//! files (a platform from GitHub at a resolved commit, `pulzr-codec bundle` from
//! a directory or GitHub), so this is pure and the same everywhere.

use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// A library as the caller fetched it.
pub struct Library {
    /// Where it came from, for the bundle's header: `owner/name@<commit>`.
    pub label: String,
    /// `pulzr-library.json`, parsed.
    pub manifest: Value,
    /// Its files by path, at least those the manifest names.
    pub files: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Bundle {
    pub source: String,
    /// Module ids in the bundle, in load order.
    pub modules: Vec<String>,
}

/// A library or module name: lower case, digits and dashes.
fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && s.as_bytes()[0].is_ascii_alphanumeric()
}

/// The module ids a source requires: every `require('<lib>/<module>')` with a
/// literal id, in order of first appearance.
pub fn requires(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    let b = source.as_bytes();
    let mut i = 0;
    while let Some(at) = source[i..].find("require") {
        let start = i + at;
        i = start + 7;
        // Not part of a longer name (`myrequire`, `required`).
        if start > 0
            && (b[start - 1].is_ascii_alphanumeric()
                || b[start - 1] == b'_'
                || b[start - 1] == b'$'
                || b[start - 1] == b'.')
        {
            continue;
        }
        let mut j = i;
        while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
            j += 1;
        }
        if j >= b.len() || b[j] != b'(' {
            continue;
        }
        j += 1;
        while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
            j += 1;
        }
        let Some(&q) = b.get(j) else { break };
        if q != b'\'' && q != b'"' {
            continue;
        }
        let Some(end) = source[j + 1..].find(q as char) else {
            break;
        };
        let id = &source[j + 1..j + 1 + end];
        if let Some((lib, module)) = id.split_once('/') {
            if name_ok(lib) && name_ok(module) && !out.iter().any(|o: &String| o == id) {
                out.push(id.to_string());
            }
        }
    }
    out
}

/// The module's source, or why it cannot be had.
fn module_source<'a>(libs: &'a BTreeMap<String, Library>, id: &str) -> Result<&'a str, String> {
    let (lib, module) = id
        .split_once('/')
        .ok_or_else(|| format!("{id} is not <library>/<module>"))?;
    let library = libs.get(lib).ok_or_else(|| {
        format!("require('{id}'): the package's device.json names no library {lib}")
    })?;
    if library.manifest.get("name").and_then(Value::as_str) != Some(lib) {
        return Err(format!(
            "{}: pulzr-library.json's name is not {lib}",
            library.label
        ));
    }
    let path = library
        .manifest
        .get("modules")
        .and_then(|m| m.get(module))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("require('{id}'): {} has no module {module}", library.label))?;
    library
        .files
        .get(path)
        .map(String::as_str)
        .ok_or_else(|| format!("{}: {path} (module {module}) is missing", library.label))
}

/// The codec with the modules it requires ahead of it.
pub fn bundle(codec: &str, libs: &BTreeMap<String, Library>) -> Result<Bundle, String> {
    for name in libs.keys() {
        if !name_ok(name) {
            return Err(format!(
                "{name:?} is not a library name (lower case, digits, - and _)"
            ));
        }
    }
    // Depth first from the codec's own requires, each module after what it
    // requires, so the order reads bottom up. A cycle is allowed, as in
    // CommonJS: a module sees the other's exports as they are at that moment.
    let mut order: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<(String, bool)> = requires(codec)
        .into_iter()
        .rev()
        .map(|id| (id, false))
        .collect();
    while let Some((id, expanded)) = stack.pop() {
        if expanded {
            order.push(id);
            continue;
        }
        if !seen.insert(id.clone()) {
            continue;
        }
        let source = module_source(libs, &id)?;
        stack.push((id, true));
        for dep in requires(source).into_iter().rev() {
            if !seen.contains(&dep) {
                stack.push((dep, false));
            }
        }
    }
    if order.is_empty() {
        return Ok(Bundle {
            source: codec.to_string(),
            modules: vec![],
        });
    }

    let used: BTreeSet<&str> = order
        .iter()
        .map(|id| id.split_once('/').unwrap().0)
        .collect();
    let mut out = String::new();
    out.push_str("/* pulzr libraries:");
    for lib in &used {
        let names: Vec<&str> = order
            .iter()
            .filter_map(|id| id.split_once('/').filter(|(l, _)| l == lib).map(|(_, m)| m))
            .collect();
        out.push_str(&format!(" {} ({});", libs[*lib].label, names.join(", ")));
    }
    out.push_str(" */\nvar require = (function () {\n  var defs = {}, loaded = {};\n");
    for id in &order {
        let source = module_source(libs, id)?;
        out.push_str(&format!(
            "  defs[{}] = function (module, exports, require) {{\n{}\n  }};\n",
            serde_json::to_string(id).unwrap(),
            source.trim_end()
        ));
    }
    out.push_str(concat!(
        "  function require(id) {\n",
        "    if (loaded[id]) return loaded[id].exports;\n",
        "    if (!defs[id]) throw new Error('No library module ' + id + ' in this codec');\n",
        "    var module = loaded[id] = { exports: {} };\n",
        "    defs[id](module, module.exports, require);\n",
        "    return module.exports;\n",
        "  }\n",
        "  return require;\n",
        "})();\n",
    ));
    out.push_str(codec);
    Ok(Bundle {
        source: out,
        modules: order,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tuya() -> BTreeMap<String, Library> {
        let mut files = BTreeMap::new();
        files.insert(
            "lib/protocol.js".into(),
            "exports.frame = function (x) { return x + 1; };".into(),
        );
        files.insert(
            "lib/plug.js".into(),
            "var p = require('tuya/protocol');\nexports.on = function () { return p.frame(1); };"
                .into(),
        );
        files.insert(
            "lib/light.js".into(),
            "var p = require( \"tuya/protocol\" );\nexports.dim = 1;".into(),
        );
        files.insert("lib/cloud.js".into(), "exports.signIn = 1;".into());
        let mut libs = BTreeMap::new();
        libs.insert("tuya".into(), Library {
            label: "The1TrueJoe/pulzr-tuya@0123456789ab".into(),
            manifest: json!({"name": "tuya", "modules": {"protocol": "lib/protocol.js", "plug": "lib/plug.js",
                                                         "light": "lib/light.js", "cloud": "lib/cloud.js"}}),
            files,
        });
        libs
    }

    #[test]
    fn only_what_the_codec_requires() {
        let b = bundle(
            "var plug = require('tuya/plug');\nfunction encodeDownlink() { return plug.on(); }",
            &tuya(),
        )
        .unwrap();
        assert_eq!(b.modules, vec!["tuya/protocol", "tuya/plug"]);
        assert!(!b.source.contains("signIn") && !b.source.contains("dim"));
        assert!(b.source.starts_with(
            "/* pulzr libraries: The1TrueJoe/pulzr-tuya@0123456789ab (protocol, plug); */"
        ));
    }

    #[test]
    fn requires_takes_literal_ids_only() {
        assert_eq!(
            requires(
                "require('a/b'); require(\"c/d\"); require(x); myrequire('e/f'); obj.require('g/h'); require('nolib')"
            ),
            vec!["a/b", "c/d"]
        );
    }

    #[test]
    fn a_codec_without_libraries_is_unchanged() {
        let b = bundle("function decodeUplink() {}", &BTreeMap::new()).unwrap();
        assert_eq!(b.source, "function decodeUplink() {}");
        assert!(b.modules.is_empty());
    }

    #[test]
    fn unknown_library_and_module_are_named() {
        assert!(
            bundle("require('zigbee/x')", &tuya())
                .unwrap_err()
                .contains("names no library zigbee")
        );
        assert!(
            bundle("require('tuya/fan')", &tuya())
                .unwrap_err()
                .contains("has no module fan")
        );
    }

    #[test]
    fn a_cycle_is_bundled_once() {
        let mut libs = tuya();
        let t = libs.get_mut("tuya").unwrap();
        t.files.insert(
            "lib/protocol.js".into(),
            "var plug = require('tuya/plug'); exports.frame = 1;".into(),
        );
        let b = bundle("require('tuya/plug')", &libs).unwrap();
        assert_eq!(b.modules.len(), 2);
    }
}
