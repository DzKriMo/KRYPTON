//! Plugins in a project (ADR 0026): installing them with the permissions
//! a person granted, and running the enabled ones as passive checks.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use krypton_domain::{Actor, AuditEvent, AuditOutcome, Confidence, Evidence, Severity, Sighting};
use krypton_http_model::{find_head_end, redact_headers};
use krypton_plugins::{Input, Manifest, Permission, Plugin};
use krypton_storage::{PluginRow, Store};
use serde::Serialize;
use time::OffsetDateTime;
use tracing::warn;
use url::Url;

use crate::service::{AppError, Krypton, SENSITIVE_HEADERS};
use crate::sitemap::{ExchangeView, path_template};

type Result<T> = std::result::Result<T, AppError>;

/// The folder inside a project that holds installed plugins.
const PLUGIN_DIR: &str = "plugins";
/// The most of a body a plugin is given.
const MAX_BODY: usize = 256 * 1024;

fn sha256(bytes: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A plugin as a person sees it in the list.
#[derive(Debug, Clone, Serialize)]
pub struct PluginInfo {
    pub manifest: Manifest,
    pub sha256: String,
    pub enabled: bool,
    pub installed_by: String,
    #[serde(with = "time::serde::rfc3339")]
    pub installed_at: OffsetDateTime,
}

fn info(row: PluginRow) -> Result<PluginInfo> {
    Ok(PluginInfo {
        manifest: serde_json::from_str(&row.manifest)
            .map_err(|e| AppError::Invalid(format!("stored plugin manifest: {e}")))?,
        sha256: row.sha256,
        enabled: row.enabled,
        installed_by: row.installed_by,
        installed_at: row.installed_at,
    })
}

/// Loads and runs a project's enabled plugins. Shared by everything
/// that runs passive checks; compiled modules are kept until a plugin
/// changes.
pub(crate) struct PluginHost {
    store: Arc<Store>,
    loaded: RwLock<Option<Arc<Vec<Plugin>>>>,
}

impl PluginHost {
    pub(crate) fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            loaded: RwLock::new(None),
        }
    }

    fn dir(&self, id: &str) -> PathBuf {
        self.store.root().join(PLUGIN_DIR).join(id)
    }

    fn forget(&self) {
        *self.loaded.write().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// The enabled plugins whose files still match what was installed. A
    /// changed or missing file keeps that plugin from running.
    fn plugins(&self) -> Arc<Vec<Plugin>> {
        if let Some(loaded) = self
            .loaded
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            return Arc::clone(loaded);
        }
        let mut plugins = Vec::new();
        match self.store.plugins() {
            Ok(rows) => {
                for row in rows.into_iter().filter(|r| r.enabled) {
                    match self.load(&row) {
                        Ok(plugin) => plugins.push(plugin),
                        Err(e) => warn!(plugin = row.id, "plugin not loaded: {e}"),
                    }
                }
            }
            Err(e) => warn!("could not read installed plugins: {e}"),
        }
        let plugins = Arc::new(plugins);
        *self.loaded.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&plugins));
        plugins
    }

    fn load(&self, row: &PluginRow) -> Result<Plugin> {
        let manifest: Manifest = serde_json::from_str(&row.manifest)
            .map_err(|e| AppError::Invalid(format!("stored manifest: {e}")))?;
        let path = self.dir(&row.id).join("plugin.wasm");
        let wasm = std::fs::read(&path)
            .map_err(|e| AppError::Invalid(format!("{}: {e}", path.display())))?;
        if sha256(&wasm) != row.sha256 {
            return Err(AppError::Invalid(format!(
                "{} changed since it was installed; install it again to run it",
                path.display()
            )));
        }
        Plugin::load(manifest, &wasm).map_err(|e| AppError::Invalid(e.to_string()))
    }

    /// Runs every enabled plugin on one exchange and returns what they
    /// saw. A plugin that fails is logged and skipped.
    pub(crate) fn check(&self, view: &ExchangeView<'_>) -> Vec<Sighting> {
        let plugins = self.plugins();
        if plugins.is_empty() {
            return Vec::new();
        }
        let Ok(url) = Url::parse(view.url) else {
            return Vec::new();
        };
        let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
        let location = format!(
            "{} {}",
            view.method.to_ascii_uppercase(),
            path_template(url.path())
        );
        let mut out = Vec::new();
        for plugin in plugins.iter() {
            let input = input(view, &plugin.manifest.permissions);
            let found = match plugin.check(&input) {
                Ok(found) => found,
                Err(e) => {
                    warn!(
                        plugin = plugin.manifest.id,
                        url = view.url,
                        "plugin failed: {e}"
                    );
                    continue;
                }
            };
            for o in found {
                let (Ok(severity), Ok(confidence)) = (
                    o.severity.parse::<Severity>(),
                    o.confidence.parse::<Confidence>(),
                ) else {
                    warn!(
                        plugin = plugin.manifest.id,
                        "a sighting with an unknown severity or confidence was skipped"
                    );
                    continue;
                };
                let id: String =
                    o.id.chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                        .take(40)
                        .collect();
                let cap = |s: &str, n: usize| -> String { s.chars().take(n).collect() };
                out.push(Sighting {
                    check: format!("plugin:{}:{id}", plugin.manifest.id),
                    title: cap(&o.title, 200),
                    severity,
                    confidence,
                    host: host.clone(),
                    location: if o.scope.as_deref() == Some("host") {
                        "*".into()
                    } else {
                        location.clone()
                    },
                    detail: cap(&o.detail, 200),
                    description: cap(
                        &format!(
                            "{}\n\nReported by the plugin {} {}.",
                            o.description, plugin.manifest.name, plugin.manifest.version
                        ),
                        4000,
                    ),
                    remediation: cap(&o.remediation, 2000),
                    reproduction: vec![format!(
                        "Look at exchange {} for what the plugin describes.",
                        view.exchange
                    )],
                    evidence: vec![Evidence {
                        exchange: Some(view.exchange),
                        part: "plugin".into(),
                        snippet: cap(&o.evidence, 300),
                    }],
                });
            }
        }
        out
    }
}

/// Splits a message into head and body text, each only if allowed.
fn parts(
    message: Option<&[u8]>,
    head: bool,
    body: bool,
    credentials: bool,
) -> (Option<String>, Option<String>) {
    let Some(message) = message else {
        return (None, None);
    };
    let message = if credentials {
        message.to_vec()
    } else {
        redact_headers(message, SENSITIVE_HEADERS).0
    };
    let end = find_head_end(&message).unwrap_or(message.len());
    let (h, b) = message.split_at(end);
    (
        head.then(|| String::from_utf8_lossy(h).into_owned()),
        body.then(|| String::from_utf8_lossy(&b[..b.len().min(MAX_BODY)]).into_owned()),
    )
}

fn input(view: &ExchangeView<'_>, granted: &[Permission]) -> Input {
    let has = |p| granted.contains(&p);
    let credentials = has(Permission::Credentials);
    let (request_head, request_body) = parts(
        Some(view.request),
        has(Permission::RequestHead),
        has(Permission::RequestBody),
        credentials,
    );
    let (response_head, response_body) = parts(
        view.response,
        has(Permission::ResponseHead),
        has(Permission::ResponseBody),
        credentials,
    );
    Input {
        url: view.url.to_string(),
        method: view.method.to_string(),
        status: view.status,
        request_head,
        request_body,
        response_head,
        response_body,
    }
}

impl Krypton {
    /// Installs a plugin from a folder holding `plugin.toml` and
    /// `plugin.wasm`. `grant` must list every permission the manifest
    /// asks for: a person sees them and agrees. The files are copied into
    /// the project and their hash kept, so a later change to them stops
    /// the plugin from running. Only people install plugins.
    pub fn install_plugin(
        &self,
        actor: &Actor,
        dir: &Path,
        grant: &[Permission],
    ) -> Result<PluginInfo> {
        if actor.is_agent() {
            return Err(AppError::NotPermitted(
                "only a person can install a plugin".into(),
            ));
        }
        let (plugin, wasm) = Plugin::from_dir(dir).map_err(|e| AppError::Invalid(e.to_string()))?;
        let manifest = plugin.manifest;
        let asked: BTreeSet<Permission> = manifest.permissions.iter().copied().collect();
        let given: BTreeSet<Permission> = grant.iter().copied().collect();
        if asked != given {
            let list = |set: &BTreeSet<Permission>| {
                set.iter()
                    .map(|p| {
                        format!(
                            "{} ({})",
                            serde_json::to_string(p)
                                .unwrap_or_default()
                                .trim_matches('"'),
                            p.describe()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            return Err(AppError::NotPermitted(format!(
                "plugin `{}` asks to see: {}. Grant exactly these to install it.",
                manifest.id,
                if asked.is_empty() {
                    "nothing".into()
                } else {
                    list(&asked)
                }
            )));
        }
        let target = self.plugin_host().dir(&manifest.id);
        std::fs::create_dir_all(&target)
            .map_err(|e| AppError::Invalid(format!("{}: {e}", target.display())))?;
        std::fs::write(target.join("plugin.wasm"), &wasm)
            .map_err(|e| AppError::Invalid(format!("{}: {e}", target.display())))?;
        std::fs::copy(dir.join("plugin.toml"), target.join("plugin.toml"))
            .map_err(|e| AppError::Invalid(format!("{}: {e}", target.display())))?;
        let row = PluginRow {
            id: manifest.id.clone(),
            manifest: serde_json::to_string(&manifest)
                .map_err(|e| AppError::Invalid(e.to_string()))?,
            sha256: sha256(&wasm),
            enabled: true,
            installed_by: actor.to_string(),
            installed_at: OffsetDateTime::now_utc(),
        };
        self.store().save_plugin(&row)?;
        self.plugin_host().forget();
        self.audit(
            AuditEvent::now(actor, "plugin.install", AuditOutcome::Allowed)
                .with_target(manifest.id.clone())
                .with_detail(format!(
                    "{} {} by {}, sha256 {}, may see: {}",
                    manifest.name,
                    manifest.version,
                    manifest.author,
                    row.sha256,
                    if manifest.permissions.is_empty() {
                        "nothing".to_string()
                    } else {
                        manifest
                            .permissions
                            .iter()
                            .map(Permission::describe)
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                )),
        )?;
        info(row)
    }

    /// Reads and checks a plugin folder without installing it, so a
    /// person can see what it is and what it asks to see.
    pub fn inspect_plugin(dir: &Path) -> Result<Manifest> {
        Plugin::from_dir(dir)
            .map(|(plugin, _)| plugin.manifest)
            .map_err(|e| AppError::Invalid(e.to_string()))
    }

    pub fn plugins(&self) -> Result<Vec<PluginInfo>> {
        self.store().plugins()?.into_iter().map(info).collect()
    }

    pub fn set_plugin_enabled(&self, actor: &Actor, id: &str, enabled: bool) -> Result<()> {
        if actor.is_agent() {
            return Err(AppError::NotPermitted(
                "only a person can turn plugins on or off".into(),
            ));
        }
        if !self.store().set_plugin_enabled(id, enabled)? {
            return Err(AppError::NotFound(format!("no plugin `{id}`")));
        }
        self.plugin_host().forget();
        self.audit(
            AuditEvent::now(
                actor,
                if enabled {
                    "plugin.enable"
                } else {
                    "plugin.disable"
                },
                AuditOutcome::Allowed,
            )
            .with_target(id.to_string()),
        )
    }

    /// Uninstalls a plugin and deletes its files. Findings it made stay.
    pub fn remove_plugin(&self, actor: &Actor, id: &str) -> Result<()> {
        if actor.is_agent() {
            return Err(AppError::NotPermitted(
                "only a person can remove a plugin".into(),
            ));
        }
        if !self.store().remove_plugin(id)? {
            return Err(AppError::NotFound(format!("no plugin `{id}`")));
        }
        let dir = self.plugin_host().dir(id);
        if dir.exists() {
            std::fs::remove_dir_all(&dir)
                .map_err(|e| AppError::Invalid(format!("{}: {e}", dir.display())))?;
        }
        self.plugin_host().forget();
        self.audit(
            AuditEvent::now(actor, "plugin.remove", AuditOutcome::Allowed)
                .with_target(id.to_string()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugins_see_only_what_they_were_granted() {
        let request = b"GET /a HTTP/1.1\r\nHost: x\r\nCookie: sid=secret\r\n\r\nbody";
        let view = ExchangeView {
            exchange: krypton_domain::ExchangeId::new(),
            method: "GET",
            url: "http://x/a",
            at: OffsetDateTime::now_utc(),
            status: Some(200),
            request,
            response: Some(b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\nhello"),
        };
        let only_head = input(&view, &[Permission::RequestHead]);
        let head = only_head.request_head.expect("head");
        assert!(head.contains("Cookie: [redacted]"));
        assert!(only_head.request_body.is_none());
        assert!(only_head.response_head.is_none());
        let all = input(
            &view,
            &[
                Permission::RequestHead,
                Permission::ResponseBody,
                Permission::Credentials,
            ],
        );
        assert!(all.request_head.expect("head").contains("sid=secret"));
        assert_eq!(all.response_body.as_deref(), Some("hello"));
    }
}
