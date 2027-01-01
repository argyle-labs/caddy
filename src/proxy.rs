use plugin_toolkit::contract::proxy::{ProxyBackend, ProxyConfig, ProxyRoute, ProxyTls};
use plugin_toolkit::contract::route::RealizeTarget;
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::{Map, Value};

use crate::api::{check_dial, check_host, Caddy};
use crate::instance;

const SERVERS: &str = "/apps/http/servers";
const POLICIES: &str = "/apps/tls/automation/policies";
const DEFAULT_ADMIN: &str = "localhost:2019";

#[derive(Debug, Clone, Copy, Default)]
pub struct CaddyProxy;

pub async fn connect() -> Result<Caddy> {
    let first = instance::enabled()?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no enabled caddy instance"))?;
    instance::connect(&first)
}

impl ProxyBackend for CaddyProxy {
    fn name(&self) -> &str {
        "caddy"
    }

    fn config(&self) -> BoxFuture<'_, Result<ProxyConfig>> {
        Box::pin(async move { Ok(read(&connect().await?.config().await?.config)) })
    }

    fn config_put(&self, config: ProxyConfig) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move { connect().await?.edit(|live| write(live, &config)).await })
    }

    fn validate(&self, config: ProxyConfig) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let caddy = connect().await?;
            let live = caddy.config().await?.config;
            check(&config, &live, caddy.base_url())
        })
    }
}

struct Managed {
    server: String,
    index: usize,
    entry: ProxyRoute,
}

fn servers(config: &Value) -> Vec<(String, &Value)> {
    config
        .pointer(SERVERS)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(name, srv)| (name.clone(), srv))
        .collect()
}

fn routes_of(srv: &Value) -> &[Value] {
    srv.get("routes")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn https_transport() -> Value {
    json!({ "protocol": "http", "tls": {} })
}

fn single_host(route: &Value) -> Option<&str> {
    let [only] = route.get("match")?.as_array()?.as_slice() else {
        return None;
    };
    let matcher = only.as_object()?;
    let [host] = matcher.get("host")?.as_array()?.as_slice() else {
        return None;
    };
    (matcher.len() == 1).then_some(host.as_str()?)
}

fn upstream_of(route: &Value) -> Option<RealizeTarget> {
    let [proxy] = route.get("handle")?.as_array()?.as_slice() else {
        return None;
    };
    let proxy = proxy.as_object()?;
    if proxy.get("handler")?.as_str()? != "reverse_proxy"
        || proxy
            .keys()
            .any(|k| !matches!(k.as_str(), "handler" | "upstreams" | "transport"))
    {
        return None;
    }
    let scheme = match proxy.get("transport") {
        None => None,
        Some(t) if *t == https_transport() => Some("https".to_owned()),
        Some(_) => return None,
    };
    let [upstream] = proxy.get("upstreams")?.as_array()?.as_slice() else {
        return None;
    };
    let upstream = upstream.as_object()?;
    if upstream.len() != 1 {
        return None;
    }
    let (host, port) = upstream.get("dial")?.as_str()?.rsplit_once(':')?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    Some(RealizeTarget {
        host: host.to_owned(),
        port: Some(port.parse().ok()?),
        scheme,
    })
}

fn skipped(srv: &Value) -> Vec<&str> {
    srv.pointer("/automatic_https/skip")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

fn internal_policy(host: &str) -> Value {
    json!({ "subjects": [host], "issuers": [{ "module": "internal" }] })
}

fn tls_of(config: &Value, srv: &Value, host: &str) -> ProxyTls {
    let internal = internal_policy(host);
    if skipped(srv).contains(&host) {
        ProxyTls::Off
    } else if config
        .pointer(POLICIES)
        .and_then(Value::as_array)
        .is_some_and(|p| p.contains(&internal))
    {
        ProxyTls::Internal
    } else {
        ProxyTls::Automatic
    }
}

fn managed(config: &Value) -> Vec<Managed> {
    let mut out = Vec::new();
    for (server, srv) in servers(config) {
        for (index, r) in routes_of(srv).iter().enumerate() {
            let (Some(host), Some(upstream)) = (single_host(r), upstream_of(r)) else {
                continue;
            };
            if r.get("terminal") != Some(&Value::Bool(true)) {
                continue;
            }
            out.push(Managed {
                server: server.clone(),
                index,
                entry: ProxyRoute {
                    route: Route::new("fqdn", "https", host, None),
                    upstream,
                    tls: tls_of(config, srv, host),
                },
            });
        }
    }
    out
}

pub fn read(config: &Value) -> ProxyConfig {
    ProxyConfig {
        routes: managed(config).into_iter().map(|m| m.entry).collect(),
    }
}

fn dial(target: &RealizeTarget) -> String {
    let port = target.port.unwrap_or_default();
    if target.host.contains(':') {
        format!("[{}]:{port}", target.host)
    } else {
        format!("{}:{port}", target.host)
    }
}

fn build(route: &ProxyRoute) -> Value {
    let mut proxy = json!({
        "handler": "reverse_proxy",
        "upstreams": [{ "dial": dial(&route.upstream) }],
    });
    if route.upstream.scheme.is_some() {
        proxy["transport"] = https_transport();
    }
    json!({
        "match": [{ "host": [route.route.value] }],
        "handle": [proxy],
        "terminal": true,
    })
}

fn object_at<'a>(root: &'a mut Value, keys: &[&str]) -> Result<&'a mut Map<String, Value>> {
    let mut cur = root;
    for k in keys {
        cur = cur
            .as_object_mut()
            .ok_or_else(|| anyhow!("caddy config at `{k}` is not an object"))?
            .entry((*k).to_owned())
            .or_insert_with(|| json!({}));
    }
    cur.as_object_mut()
        .ok_or_else(|| anyhow!("caddy config at `{}` is not an object", keys.join(".")))
}

pub fn list_at<'a>(root: &'a mut Value, keys: &[&str]) -> Result<&'a mut Vec<Value>> {
    let (last, parents) = keys
        .split_last()
        .ok_or_else(|| anyhow!("empty config path"))?;
    object_at(root, parents)?
        .entry((*last).to_owned())
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| anyhow!("caddy config at `{}` is not a list", keys.join(".")))
}

fn server_for_new(config: &Value) -> Result<String> {
    let all = servers(config);
    let on_443: Vec<&String> = all
        .iter()
        .filter(|(_, srv)| {
            srv.get("listen")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .any(|l| l.ends_with(":443"))
        })
        .map(|(name, _)| name)
        .collect();
    match (on_443.as_slice(), all.as_slice()) {
        ([only], _) => Ok((*only).clone()),
        ([], [(only, _)]) => Ok(only.clone()),
        _ => bail!("cannot pick an http server for new routes: need exactly one listening on :443"),
    }
}

fn hand_written(config: &Value, host: &str) -> bool {
    servers(config).iter().any(|(_, srv)| {
        routes_of(srv).iter().any(|r| {
            r.get("match")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|m| m.get("host").and_then(Value::as_array))
                .flatten()
                .any(|h| h.as_str() == Some(host))
        })
    })
}

fn set_entry(config: &mut Value, keys: &[&str], entry: Value, present: bool) -> Result<()> {
    let pointer = format!("/{}", keys.join("/"));
    if !present && config.pointer(&pointer).is_none() {
        return Ok(());
    }
    let list = list_at(config, keys)?;
    list.retain(|e| *e != entry);
    if present {
        list.insert(0, entry);
    }
    Ok(())
}

fn set_tls(config: &mut Value, server: &str, host: &str, tls: Option<ProxyTls>) -> Result<()> {
    let skip = ["apps", "http", "servers", server, "automatic_https", "skip"];
    set_entry(config, &skip, Value::from(host), tls == Some(ProxyTls::Off))?;
    let policies = ["apps", "tls", "automation", "policies"];
    set_entry(
        config,
        &policies,
        internal_policy(host),
        tls == Some(ProxyTls::Internal),
    )
}

pub fn write(config: &mut Value, desired: &ProxyConfig) -> Result<()> {
    let wanted = |host: &str| desired.routes.iter().any(|r| r.route.value == host);
    let current = managed(config);
    for gone in current
        .iter()
        .rev()
        .filter(|m| !wanted(&m.entry.route.value))
    {
        list_at(config, &["apps", "http", "servers", &gone.server, "routes"])?.remove(gone.index);
        set_tls(config, &gone.server, &gone.entry.route.value, None)?;
    }
    let kept: Vec<Managed> = managed(config);
    for route in &desired.routes {
        let host = route.route.value.as_str();
        let server = match kept.iter().find(|m| m.entry.route.value == host) {
            Some(m) => {
                list_at(config, &["apps", "http", "servers", &m.server, "routes"])?[m.index] =
                    build(route);
                m.server.clone()
            }
            None => {
                if hand_written(config, host) {
                    bail!("{host} is served by a hand-written route; change it in caddy");
                }
                let server = server_for_new(config)?;
                let last = managed(config)
                    .iter()
                    .filter(|m| m.server == server)
                    .map(|m| m.index + 1)
                    .max();
                let routes = list_at(config, &["apps", "http", "servers", &server, "routes"])?;
                let at = last
                    .or_else(|| routes.iter().position(|r| r.get("match").is_none()))
                    .unwrap_or(routes.len());
                routes.insert(at, build(route));
                server
            }
        };
        set_tls(config, &server, host, Some(route.tls))?;
    }
    if config.pointer("/admin/config/persist") == Some(&Value::Bool(false)) {
        object_at(config, &["admin", "config"])?.insert("persist".to_owned(), Value::Bool(true));
    }
    Ok(())
}

fn authority(addr: &str) -> String {
    let addr = addr.split_once("://").map_or(addr, |(_, rest)| rest);
    let addr = addr.split('/').next().unwrap_or(addr);
    let addr = addr
        .strip_prefix("tcp/")
        .unwrap_or(addr)
        .to_ascii_lowercase();
    addr.replace("localhost", "127.0.0.1")
}

pub fn check(desired: &ProxyConfig, live: &Value, base_url: &str) -> Result<()> {
    let admin = live
        .pointer("/admin/listen")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_ADMIN);
    let admin = [authority(admin), authority(base_url)];
    let base_host = authority(base_url);
    let base_host = base_host
        .rsplit_once(':')
        .map_or(base_host.as_str(), |(h, _)| h);
    let mut seen = std::collections::BTreeSet::new();
    for r in &desired.routes {
        let host = r.route.value.as_str();
        check_host(host)?;
        if !seen.insert(host) {
            bail!("{host} is routed twice");
        }
        if r.upstream.port.is_none() {
            bail!("{host}: the upstream needs a port");
        }
        if !matches!(r.upstream.scheme.as_deref(), None | Some("https")) {
            bail!("{host}: upstream scheme is `https` or unset (plain http)");
        }
        let dial = dial(&r.upstream);
        check_dial(&dial)?;
        if admin.contains(&authority(&dial)) {
            bail!("refusing to route {host} to {dial}: it is this caddy's admin API");
        }
        if host == base_host {
            bail!("refusing to route {host}: orca reaches this caddy's admin API through it");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(host: &str, tls: ProxyTls) -> ProxyRoute {
        ProxyRoute {
            route: Route::new("fqdn", "https", host, None),
            upstream: RealizeTarget {
                host: "10.0.0.5".into(),
                port: Some(8080),
                scheme: None,
            },
            tls,
        }
    }

    fn base() -> Value {
        json!({
            "apps": { "http": { "servers": { "srv0": {
                "listen": [":443"],
                "routes": [
                    { "match": [{ "host": ["hand.example"], "path": ["/x"] }],
                      "handle": [{ "handler": "static_response" }] },
                    { "handle": [{ "handler": "static_response" }] }
                ]
            } } } }
        })
    }

    #[test]
    fn write_then_read_round_trips() {
        let mut config = base();
        let desired = ProxyConfig {
            routes: vec![
                route("a.example", ProxyTls::Automatic),
                route("b.example", ProxyTls::Internal),
                route("c.example", ProxyTls::Off),
            ],
        };
        write(&mut config, &desired).unwrap();
        assert_eq!(read(&config), desired);
        let routes = config.pointer("/apps/http/servers/srv0/routes").unwrap();
        assert!(routes[4].get("match").is_none(), "catch-all stays last");
    }

    #[test]
    fn removing_a_route_leaves_hand_written_routes() {
        let mut config = base();
        let both = ProxyConfig {
            routes: vec![
                route("a.example", ProxyTls::Internal),
                route("b.example", ProxyTls::Off),
            ],
        };
        write(&mut config, &both).unwrap();
        let one = ProxyConfig {
            routes: vec![route("b.example", ProxyTls::Off)],
        };
        write(&mut config, &one).unwrap();
        assert_eq!(read(&config), one);
        assert_eq!(config.pointer(POLICIES), Some(&json!([])));
        assert_eq!(
            config
                .pointer("/apps/http/servers/srv0/routes")
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            3
        );
    }

    #[test]
    fn hand_written_hosts_are_refused() {
        let mut config = base();
        let desired = ProxyConfig {
            routes: vec![route("hand.example", ProxyTls::Automatic)],
        };
        assert!(write(&mut config, &desired).is_err());
    }

    #[test]
    fn write_turns_persistence_back_on() {
        let mut config = base();
        config["admin"] = json!({ "config": { "persist": false } });
        write(&mut config, &ProxyConfig::default()).unwrap();
        assert_eq!(
            config.pointer("/admin/config/persist"),
            Some(&Value::Bool(true))
        );
    }

    #[test]
    fn check_refuses_the_admin_api() {
        let mut r = route("a.example", ProxyTls::Automatic);
        r.upstream.host = "localhost".into();
        r.upstream.port = Some(2019);
        let desired = ProxyConfig { routes: vec![r] };
        assert!(check(&desired, &json!({}), "http://10.0.0.2:2019").is_err());
        let mut fine = desired.clone();
        fine.routes[0].upstream.port = Some(8080);
        check(&fine, &json!({}), "http://10.0.0.2:2019").unwrap();
    }

    #[test]
    fn check_refuses_bad_upstreams() {
        let mut r = route("a.example", ProxyTls::Automatic);
        r.upstream.port = None;
        assert!(check(
            &ProxyConfig {
                routes: vec![r.clone()]
            },
            &json!({}),
            "http://x:2019"
        )
        .is_err());
        r.upstream.port = Some(80);
        r.upstream.scheme = Some("ftp".into());
        assert!(check(
            &ProxyConfig { routes: vec![r] },
            &json!({}),
            "http://x:2019"
        )
        .is_err());
    }
}
