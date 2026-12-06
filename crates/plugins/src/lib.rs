//! Sandboxed WebAssembly plugins (ADR 0026).
//!
//! A plugin is a folder with `plugin.toml` (its manifest) and
//! `plugin.wasm`. Version 1 of the plugin interface has one kind,
//! passive checks: the host passes a description of one exchange as JSON
//! and the plugin returns what it saw, as JSON.
//!
//! The module may import nothing, so it has no way to reach files, the
//! network, the clock or the host beyond its input. It runs in an
//! interpreter with a fuel budget (instructions) and a memory cap, and a
//! fresh instance for every call, so nothing carries over between
//! exchanges.

use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

/// The plugin interface version this host speaks.
pub const API_VERSION: u32 = 1;
/// The most fuel (roughly, instructions) a manifest may ask for per call.
pub const MAX_FUEL: u64 = 500_000_000;
/// The most memory a manifest may ask for.
pub const MAX_MEMORY_MB: u32 = 64;
/// The most a plugin may return per call.
pub const MAX_OUTPUT: usize = 256 * 1024;
/// The most sightings kept from one call.
pub const MAX_SIGHTINGS: usize = 20;

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("{0}")]
    Manifest(String),
    #[error("plugin module: {0}")]
    Module(String),
    #[error("plugin run: {0}")]
    Run(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

type Result<T> = std::result::Result<T, PluginError>;

/// What a plugin may see of an exchange. Anything not granted is left
/// out of its input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Permission {
    RequestHead,
    RequestBody,
    ResponseHead,
    ResponseBody,
    /// Credential header values (cookies, tokens) unredacted. Without it,
    /// they arrive as `[redacted]`.
    Credentials,
}

impl Permission {
    pub fn describe(&self) -> &'static str {
        match self {
            Permission::RequestHead => "request line and headers",
            Permission::RequestBody => "request bodies",
            Permission::ResponseHead => "status line and response headers",
            Permission::ResponseBody => "response bodies",
            Permission::Credentials => "cookies, tokens and other credentials, unredacted",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PluginKind {
    PassiveCheck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default = "default_fuel")]
    pub fuel: u64,
    #[serde(default = "default_memory")]
    pub memory_mb: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            fuel: default_fuel(),
            memory_mb: default_memory(),
        }
    }
}

fn default_fuel() -> u64 {
    20_000_000
}

fn default_memory() -> u32 {
    16
}

/// `plugin.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Lowercase letters, digits and hyphens, at most 40.
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub author: String,
    pub license: String,
    /// The plugin interface version the module was built for.
    pub api: u32,
    pub kind: PluginKind,
    pub permissions: Vec<Permission>,
    #[serde(default)]
    pub limits: Limits,
}

impl Manifest {
    pub fn parse(text: &str) -> Result<Self> {
        let m: Manifest =
            toml::from_str(text).map_err(|e| PluginError::Manifest(format!("plugin.toml: {e}")))?;
        let id_ok = !m.id.is_empty()
            && m.id.len() <= 40
            && m.id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !id_ok {
            return Err(PluginError::Manifest(format!(
                "plugin id `{}` must be 1 to 40 lowercase letters, digits and hyphens",
                m.id
            )));
        }
        if m.api != API_VERSION {
            return Err(PluginError::Manifest(format!(
                "plugin `{}` is for interface version {}; this KRYPTON speaks {API_VERSION}",
                m.id, m.api
            )));
        }
        if m.limits.fuel == 0 || m.limits.fuel > MAX_FUEL {
            return Err(PluginError::Manifest(format!(
                "fuel must be 1 to {MAX_FUEL}"
            )));
        }
        if m.limits.memory_mb == 0 || m.limits.memory_mb > MAX_MEMORY_MB {
            return Err(PluginError::Manifest(format!(
                "memory_mb must be 1 to {MAX_MEMORY_MB}"
            )));
        }
        for (field, value) in [
            ("name", &m.name),
            ("version", &m.version),
            ("author", &m.author),
            ("license", &m.license),
        ] {
            if value.trim().is_empty() || value.len() > 200 {
                return Err(PluginError::Manifest(format!(
                    "{field} must be 1 to 200 characters"
                )));
            }
        }
        Ok(m)
    }
}

/// One exchange as a plugin sees it, limited to what it may see.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Input {
    pub url: String,
    pub method: String,
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_head: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_head: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_body: Option<String>,
}

/// One thing a plugin saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Output {
    /// A short id for this kind of issue within the plugin.
    pub id: String,
    pub title: String,
    /// info, low, medium, high or critical.
    pub severity: String,
    /// tentative, firm or certain.
    pub confidence: String,
    /// `host` for an issue with the whole host, `endpoint` (the default)
    /// for one with this method and path.
    #[serde(default)]
    pub scope: Option<String>,
    /// What tells this sighting apart from others of the same id at the
    /// same place, such as a header or parameter name.
    #[serde(default)]
    pub detail: String,
    pub description: String,
    #[serde(default)]
    pub remediation: String,
    /// What in the exchange shows it.
    pub evidence: String,
}

/// A checked, compiled plugin, ready to run many times.
pub struct Plugin {
    pub manifest: Manifest,
    engine: Engine,
    module: Module,
}

impl std::fmt::Debug for Plugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plugin")
            .field("id", &self.manifest.id)
            .finish_non_exhaustive()
    }
}

struct State {
    limits: StoreLimits,
}

impl Plugin {
    /// Checks a module against its manifest: it imports nothing and
    /// exports `memory`, `alloc` and `check`.
    pub fn load(manifest: Manifest, wasm: &[u8]) -> Result<Self> {
        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, wasm).map_err(|e| PluginError::Module(e.to_string()))?;
        if let Some(import) = module.imports().next() {
            return Err(PluginError::Module(format!(
                "plugins may not import anything, and this one imports `{}::{}`",
                import.module(),
                import.name()
            )));
        }
        let exports: Vec<String> = module.exports().map(|e| e.name().to_string()).collect();
        for needed in ["memory", "alloc", "check"] {
            if !exports.iter().any(|e| e == needed) {
                return Err(PluginError::Module(format!(
                    "the module does not export `{needed}`"
                )));
            }
        }
        Ok(Self {
            manifest,
            engine,
            module,
        })
    }

    /// Reads `plugin.toml` and `plugin.wasm` from a folder.
    pub fn from_dir(dir: &Path) -> Result<(Self, Vec<u8>)> {
        let manifest = Manifest::parse(&std::fs::read_to_string(dir.join("plugin.toml"))?)?;
        let wasm = std::fs::read(dir.join("plugin.wasm"))?;
        Ok((Self::load(manifest, &wasm)?, wasm))
    }

    /// Runs the check on one exchange, in a fresh instance with the
    /// manifest's fuel and memory. Returns what it saw.
    pub fn check(&self, input: &Input) -> Result<Vec<Output>> {
        let run = |e: wasmi::Error| PluginError::Run(e.to_string());
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.manifest.limits.memory_mb as usize * 1024 * 1024)
            .instances(1)
            .build();
        let mut store = Store::new(&self.engine, State { limits });
        store.limiter(|s| &mut s.limits);
        store.set_fuel(self.manifest.limits.fuel).map_err(run)?;
        let linker: Linker<State> = Linker::new(&self.engine);
        let instance = linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(run)?;
        let memory = instance
            .get_memory(&store, "memory")
            .ok_or_else(|| PluginError::Run("no memory export".into()))?;
        let alloc = instance
            .get_typed_func::<i32, i32>(&store, "alloc")
            .map_err(run)?;
        let check = instance
            .get_typed_func::<(i32, i32), i64>(&store, "check")
            .map_err(run)?;

        let bytes = serde_json::to_vec(input).map_err(|e| PluginError::Run(e.to_string()))?;
        let len =
            i32::try_from(bytes.len()).map_err(|_| PluginError::Run("input too large".into()))?;
        let ptr = alloc.call(&mut store, len).map_err(run)?;
        memory
            .write(&mut store, ptr as u32 as usize, &bytes)
            .map_err(|e| PluginError::Run(format!("writing input: {e}")))?;
        let packed = check.call(&mut store, (ptr, len)).map_err(run)? as u64;
        let (out_ptr, out_len) = ((packed >> 32) as usize, (packed & 0xffff_ffff) as usize);
        if out_len > MAX_OUTPUT {
            return Err(PluginError::Run(format!(
                "output of {out_len} bytes is over the {MAX_OUTPUT} byte limit"
            )));
        }
        let mut out = vec![0u8; out_len];
        memory
            .read(&store, out_ptr, &mut out)
            .map_err(|e| PluginError::Run(format!("reading output: {e}")))?;
        let mut outputs: Vec<Output> = serde_json::from_slice(&out)
            .map_err(|e| PluginError::Run(format!("output is not a list of sightings: {e}")))?;
        outputs.truncate(MAX_SIGHTINGS);
        Ok(outputs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str = r#"
id = "always"
name = "Always"
version = "0.1.0"
description = "Reports one thing for every exchange."
author = "Test"
license = "Apache-2.0"
api = 1
kind = "passive-check"
permissions = ["response-head"]
"#;

    /// Returns a fixed JSON answer placed in its data section.
    fn module(answer: &str, extra: &str) -> Vec<u8> {
        let escaped: String = answer.bytes().map(|b| format!("\\{b:02x}")).collect();
        let len = answer.len();
        wat::parse_str(format!(
            r#"(module
                (memory (export "memory") 1)
                (global $next (mut i32) (i32.const 4096))
                (data (i32.const 0) "{escaped}")
                (func (export "alloc") (param $n i32) (result i32)
                    (local $p i32)
                    global.get $next
                    local.set $p
                    global.get $next
                    local.get $n
                    i32.add
                    global.set $next
                    local.get $p)
                (func (export "check") (param i32 i32) (result i64)
                    {extra}
                    i64.const {len})
            )"#
        ))
        .expect("wat")
    }

    fn manifest() -> Manifest {
        Manifest::parse(MANIFEST).expect("manifest")
    }

    #[test]
    fn manifests_are_checked() {
        assert_eq!(manifest().permissions, [Permission::ResponseHead]);
        assert!(Manifest::parse(&MANIFEST.replace("\"always\"", "\"Bad Id\"")).is_err());
        assert!(Manifest::parse(&MANIFEST.replace("api = 1", "api = 9")).is_err());
        assert!(Manifest::parse(&format!("{MANIFEST}\n[limits]\nmemory_mb = 4096\n")).is_err());
        assert!(Manifest::parse(&MANIFEST.replace("response-head", "the-filesystem")).is_err());
    }

    #[test]
    fn a_plugin_reports_what_it_sees() {
        let answer = r#"[{"id":"x","title":"Seen","severity":"low","confidence":"firm","description":"d","evidence":"e"}]"#;
        let plugin = Plugin::load(manifest(), &module(answer, "")).expect("load");
        let out = plugin.check(&Input::default()).expect("check");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].title, "Seen");
    }

    #[test]
    fn imports_are_refused() {
        let wasm = wat::parse_str(
            r#"(module (import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32))))"#,
        )
        .expect("wat");
        let err = Plugin::load(manifest(), &wasm).expect_err("refused");
        assert!(err.to_string().contains("may not import"), "{err}");
        let missing = wat::parse_str("(module (memory (export \"memory\") 1))").expect("wat");
        assert!(Plugin::load(manifest(), &missing).is_err());
    }

    #[test]
    fn endless_loops_run_out_of_fuel() {
        let plugin = Plugin::load(manifest(), &module("[]", "(loop $l (br $l))")).expect("load");
        let err = plugin.check(&Input::default()).expect_err("out of fuel");
        assert!(err.to_string().to_lowercase().contains("fuel"), "{err}");
    }

    #[test]
    fn memory_is_capped() {
        // Ask for 100 more pages (6.4 MiB) under a 1 MiB cap.
        let grow = "i32.const 100 memory.grow i32.const -1 i32.eq (if (then unreachable))";
        let mut m = manifest();
        m.limits.memory_mb = 1;
        let plugin = Plugin::load(m, &module("[]", grow)).expect("load");
        assert!(plugin.check(&Input::default()).is_err());
    }
}
