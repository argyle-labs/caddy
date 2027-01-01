use plugin_toolkit::contract::cert::{CertProvider, CertRequest, Certificate};
use plugin_toolkit::contract::proxy::ProxyTls;
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::Value;

use crate::api::check_host;
use crate::proxy::{connect, list_at, read};

const AUTOMATE: &str = "/apps/tls/certificates/automate";

#[derive(Debug, Clone, Copy, Default)]
pub struct CaddyCerts;

impl CertProvider for CaddyCerts {
    fn name(&self) -> &str {
        "caddy"
    }

    fn certs(&self) -> BoxFuture<'_, Result<Vec<Certificate>>> {
        Box::pin(async move { Ok(certs(&connect().await?.config().await?.config)) })
    }

    fn issue(&self, request: CertRequest) -> BoxFuture<'_, Result<Certificate>> {
        Box::pin(async move { ensure(request).await })
    }

    fn renew(&self, request: CertRequest) -> BoxFuture<'_, Result<Certificate>> {
        Box::pin(async move { ensure(request).await })
    }
}

fn host_matches(pattern: &str, host: &str) -> bool {
    let p: Vec<&str> = pattern.split('.').collect();
    let h: Vec<&str> = host.split('.').collect();
    p.len() == h.len() && p.iter().zip(&h).all(|(p, h)| *p == "*" || p == h)
}

fn issuer(config: &Value, host: &str) -> String {
    let policy = config
        .pointer("/apps/tls/automation/policies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|p| match p.get("subjects").and_then(Value::as_array) {
            None => true,
            Some(subjects) => subjects
                .iter()
                .filter_map(Value::as_str)
                .any(|s| host_matches(s, host)),
        });
    let issuers = policy
        .and_then(|p| p.get("issuers"))
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let module = |i: &Value| i.get("module").and_then(Value::as_str).map(str::to_owned);
    if issuers
        .iter()
        .any(|i| i.pointer("/challenges/dns").is_some())
    {
        "acme-dns01".to_owned()
    } else {
        issuers
            .first()
            .and_then(module)
            .unwrap_or_else(|| "acme".to_owned())
    }
}

fn automated(config: &Value) -> Vec<String> {
    config
        .pointer(AUTOMATE)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

pub fn certs(config: &Value) -> Vec<Certificate> {
    let mut names = automated(config);
    names.extend(
        read(config)
            .routes
            .into_iter()
            .filter(|r| r.tls != ProxyTls::Off)
            .map(|r| r.route.value),
    );
    names.sort();
    names.dedup();
    names
        .into_iter()
        .map(|name| Certificate {
            issuer: issuer(config, &name),
            names: vec![name],
            not_after: String::new(),
        })
        .collect()
}

pub fn automate(config: &mut Value, names: &[String]) -> Result<()> {
    let list = list_at(config, &["apps", "tls", "certificates", "automate"])?;
    for name in names {
        if !list.iter().any(|v| v.as_str() == Some(name)) {
            list.push(Value::from(name.as_str()));
        }
    }
    Ok(())
}

async fn ensure(request: CertRequest) -> Result<Certificate> {
    if request.names.is_empty() {
        bail!("a certificate needs at least one name");
    }
    for name in &request.names {
        check_host(name)?;
    }
    let caddy = connect().await?;
    caddy
        .edit(|config| automate(config, &request.names))
        .await?;
    let config = caddy.config().await?.config;
    Ok(Certificate {
        issuer: issuer(&config, &request.names[0]),
        names: request.names,
        not_after: String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automated_names_are_listed_with_their_issuer() {
        let mut config = json!({ "apps": { "tls": { "automation": { "policies": [
            { "subjects": ["*.lan.example"], "issuers": [{ "module": "acme", "challenges": { "dns": {} } }] },
            { "subjects": ["box.internal"], "issuers": [{ "module": "internal" }] }
        ] } } } });
        let names = vec!["a.lan.example".to_owned(), "box.internal".to_owned()];
        automate(&mut config, &names).unwrap();
        automate(&mut config, &names).unwrap();
        let listed = certs(&config);
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].issuer, "acme-dns01");
        assert_eq!(listed[1].issuer, "internal");
    }

    #[test]
    fn uncovered_names_use_caddy_default_acme() {
        let config =
            json!({ "apps": { "tls": { "certificates": { "automate": ["x.example"] } } } });
        assert_eq!(certs(&config)[0].issuer, "acme");
    }
}
