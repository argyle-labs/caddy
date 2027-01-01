use plugin_toolkit::contract::diagnostics::{
    DiagnoseArgs, DiagnosticsProvider, Finding, FindingKind, Severity,
};
use plugin_toolkit::contract::remediation::ManualSteps;
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::Value;

use crate::instance;

pub const PERSIST_OFF: &str = "caddy-persist-off";
pub const AUTOSAVE: &str = "/var/lib/caddy/.config/caddy/autosave.json";
pub const DROP_IN: &str = "/etc/systemd/system/caddy.service.d/orca-adopt.conf";

#[derive(Debug, Clone, Copy, Default)]
pub struct CaddyDiagnostics;

impl DiagnosticsProvider for CaddyDiagnostics {
    fn name(&self) -> &str {
        "caddy"
    }

    fn kinds(&self) -> Vec<FindingKind> {
        vec![PERSIST_OFF.into()]
    }

    fn diagnose(&self, _args: DiagnoseArgs) -> BoxFuture<'_, Result<Vec<Finding>>> {
        Box::pin(async move {
            let mut findings = Vec::new();
            for i in instance::enabled()? {
                let config = instance::connect(&i)?.config().await?.config;
                findings.extend(persist_off(&i.name, &config));
            }
            Ok(findings)
        })
    }
}

fn resume_from_autosave() -> ManualSteps {
    ManualSteps::new("the host's service manager decides what caddy loads at start")
        .step(
            "Start caddy from its autosave",
            format!(
                "Write a drop-in that sets `ExecStart=/usr/bin/caddy run --resume --config \
                 /etc/caddy/Caddyfile --adapter caddyfile` and clears `ExecReload`, after \
                 checking `caddy validate --config {AUTOSAVE}` passes"
            ),
        )
        .file(DROP_IN)
        .command("systemctl daemon-reload && systemctl restart caddy")
        .verify("systemctl show caddy -p ExecStart shows --resume")
        .on("the caddy host", "root")
        .unblocks("proxy writes survive caddy restarts and reloads")
}

pub fn persist_off(instance: &str, config: &Value) -> Option<Finding> {
    (config.pointer("/admin/config/persist") == Some(&Value::Bool(false))).then(|| {
        Finding {
            source: "caddy".to_owned(),
            kind: PERSIST_OFF.into(),
            subject: instance.to_owned(),
            severity: Severity::Warn,
            cause: "admin.config.persist is false, so a restart discards proxy writes".to_owned(),
            detail: "the next proxy write turns persistence back on".to_owned(),
            remediation: Vec::new(),
        }
        .fix(resume_from_autosave())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persist_off_is_a_finding_with_host_steps() {
        let off = json!({ "admin": { "config": { "persist": false } } });
        let finding = persist_off("edge", &off).unwrap();
        assert_eq!(finding.remediation.len(), 1);
        assert!(persist_off("edge", &json!({})).is_none());
    }
}
