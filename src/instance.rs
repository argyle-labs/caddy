use plugin_toolkit::anyhow::Result;
use plugin_toolkit::contract::config::OrcaEnv;
use plugin_toolkit::instances::{instances, InstanceConfig, PluginInstance};
use plugin_toolkit::secrets::get_required;
use plugin_toolkit::tool_manifest::minimal_ctx;
use serde::Deserialize;

use crate::api::Caddy;

#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
pub struct CaddyInstance {
    pub admin_url: String,
}

impl InstanceConfig for CaddyInstance {
    const PLUGIN: &'static str = "caddy";
}

pub fn enabled() -> Result<Vec<PluginInstance<CaddyInstance>>> {
    let mut ctx = minimal_ctx(OrcaEnv::default());
    ctx.set_plugin_principal(CaddyInstance::PLUGIN);
    let mut all: Vec<_> = instances::<CaddyInstance>(&ctx)?
        .into_iter()
        .filter(|i| i.enabled)
        .collect();
    all.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(all)
}

pub fn connect(instance: &PluginInstance<CaddyInstance>) -> Result<Caddy> {
    let api_key = instance
        .secrets
        .get("api_key")
        .map(|decl| get_required(&decl.path.to_string()))
        .transpose()?;
    Caddy::new(&instance.config.admin_url, api_key)
}
