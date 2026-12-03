#![allow(clippy::disallowed_types)]

use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::{Map, Value};

use crate::redact::strip_userinfo;
use crate::tls::{host_matches, Change};

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyRoute {
    pub server: String,
    pub hosts: Vec<String>,
    pub upstreams: Vec<String>,
    pub nested: bool,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "snake_case")]
pub enum RouteAction {
    Unchanged,
    Updated,
    Inserted,
    Removed,
    HostDropped,
}

#[derive(Debug, Clone)]
pub struct RouteEdit {
    pub action: RouteAction,
    pub index: usize,
    pub changes: Vec<Change>,
    pub warnings: Vec<String>,
}

pub fn list_routes(config: &Value) -> Vec<ProxyRoute> {
    let mut out = Vec::new();
    for (server, srv) in servers_map(config).into_iter().flatten() {
        walk(server, server_routes(srv), &[], false, &mut out);
    }
    out
}

fn walk(
    server: &str,
    routes: &[Value],
    inherited: &[String],
    nested: bool,
    out: &mut Vec<ProxyRoute>,
) {
    for r in routes {
        let own = route_hosts(r);
        let (hosts, nested) = match (own.is_empty(), inherited.is_empty()) {
            (true, _) => (inherited.to_vec(), nested),
            (false, true) => (own, nested),
            (false, false) => (own, true),
        };
        let handlers = r
            .get("handle")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        let dials: Vec<String> = handlers
            .iter()
            .filter(|h| h.get("handler").and_then(Value::as_str) == Some("reverse_proxy"))
            .flat_map(dials_of)
            .collect();
        if handlers
            .iter()
            .any(|h| h.get("handler").and_then(Value::as_str) == Some("reverse_proxy"))
        {
            out.push(ProxyRoute {
                server: server.to_string(),
                hosts: hosts.clone(),
                upstreams: dials,
                nested,
            });
        }
        for sub in handlers
            .iter()
            .filter(|h| h.get("handler").and_then(Value::as_str) == Some("subroute"))
        {
            let inner = sub
                .get("routes")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            walk(server, inner, &hosts, nested, out);
        }
    }
}

fn dials_of(h: &Value) -> Vec<String> {
    h.get("upstreams")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|u| u.get("dial").and_then(Value::as_str))
        .map(|d| strip_userinfo(d).unwrap_or_else(|| d.to_string()))
        .collect()
}

pub fn server_names(config: &Value) -> Vec<String> {
    servers_map(config)
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default()
}

pub fn choose_server(config: &Value, requested: Option<&str>) -> Result<String> {
    let names = server_names(config);
    match requested {
        Some(name) if names.iter().any(|n| n == name) => Ok(name.to_string()),
        Some(name) => bail!("no http server '{name}' (have: {})", join_or_none(&names)),
        None => match names.as_slice() {
            [only] => Ok(only.clone()),
            [] => bail!("no apps.http.servers configured; specify --server"),
            _ => bail!(
                "multiple http servers ({}); specify --server",
                join_or_none(&names)
            ),
        },
    }
}

/// Server to edit: `requested`, else the one listening on :443, else the sole server.
pub fn https_server(config: &Value, requested: Option<&str>) -> Result<String> {
    if requested.is_some() {
        return choose_server(config, requested);
    }
    let tls: Vec<&String> = servers_map(config)
        .into_iter()
        .flatten()
        .filter(|(_, srv)| {
            srv.get("listen")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .any(listens_on_443)
        })
        .map(|(name, _)| name)
        .collect();
    match tls.as_slice() {
        [only] => Ok((*only).clone()),
        [] if server_names(config).len() > 1 => bail!(
            "no http server listens on :443 (have: {}); specify --server",
            join_or_none(&server_names(config))
        ),
        [] => choose_server(config, None),
        many => bail!(
            "multiple http servers listen on :443 ({}); specify --server",
            many.iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn listens_on_443(listen: &str) -> bool {
    let addr = listen.split_once('/').map_or(listen, |(_, rest)| rest);
    let port = match addr.rsplit_once(']') {
        Some((_, rest)) => rest.strip_prefix(':'),
        None => addr.rsplit_once(':').map(|(_, p)| p),
    };
    let Some(port) = port else {
        return false;
    };
    let (lo, hi) = port.split_once('-').unwrap_or((port, port));
    match (lo.parse::<u16>(), hi.parse::<u16>()) {
        (Ok(lo), Ok(hi)) => (lo..=hi).contains(&443),
        _ => false,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyOptions {
    pub streaming: bool,
    pub max_body_bytes: Option<u64>,
    pub balancing: Option<Balancing>,
}

#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "snake_case")]
pub enum LbPolicy {
    #[default]
    First,
    RoundRobin,
    Random,
    LeastConn,
    IpHash,
}

impl LbPolicy {
    const ALL: [LbPolicy; 5] = [
        LbPolicy::First,
        LbPolicy::RoundRobin,
        LbPolicy::Random,
        LbPolicy::LeastConn,
        LbPolicy::IpHash,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            LbPolicy::First => "first",
            LbPolicy::RoundRobin => "round_robin",
            LbPolicy::Random => "random",
            LbPolicy::LeastConn => "least_conn",
            LbPolicy::IpHash => "ip_hash",
        }
    }

    pub fn parse(name: &str) -> Result<LbPolicy> {
        Self::ALL
            .into_iter()
            .find(|p| p.as_str() == name)
            .ok_or_else(|| {
                anyhow!(
                    "unknown lb_policy {name:?} (expected one of: {})",
                    Self::ALL.map(LbPolicy::as_str).join(", ")
                )
            })
    }
}

/// Upstream selection and failover for a route with several targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Balancing {
    pub policy: LbPolicy,
    pub try_duration: String,
    pub fail_duration: String,
    pub active_health: Option<ActiveHealth>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveHealth {
    pub uri: String,
    pub interval: String,
    pub timeout: String,
}

fn load_balancing_json(b: &Balancing) -> Value {
    json!({
        "selection_policy": { "policy": b.policy.as_str() },
        "try_duration": b.try_duration,
    })
}

fn health_checks_json(b: &Balancing) -> Value {
    let mut checks = json!({ "passive": { "fail_duration": b.fail_duration } });
    if let Some(active) = &b.active_health {
        checks["active"] = json!({
            "uri": active.uri,
            "interval": active.interval,
            "timeout": active.timeout,
        });
    }
    checks
}

fn apply_balancing(proxy: &mut Value, balancing: &Balancing) {
    proxy["load_balancing"] = load_balancing_json(balancing);
    proxy["health_checks"] = health_checks_json(balancing);
}

fn clear_balancing(proxy: &mut Value) {
    if let Some(proxy) = proxy.as_object_mut() {
        proxy.remove("load_balancing");
        proxy.remove("health_checks");
    }
}

fn read_balancing(proxy: &Value) -> Option<Option<Balancing>> {
    let (lb, checks) = match (proxy.get("load_balancing"), proxy.get("health_checks")) {
        (None, None) => return Some(None),
        (Some(lb), Some(checks)) => (lb, checks),
        _ => return None,
    };
    let text = |v: &Value, path: &str| v.pointer(path).and_then(Value::as_str).map(str::to_owned);
    let active_health = match checks.get("active") {
        None => None,
        Some(active) => Some(ActiveHealth {
            uri: text(active, "/uri")?,
            interval: text(active, "/interval")?,
            timeout: text(active, "/timeout")?,
        }),
    };
    let balancing = Balancing {
        policy: LbPolicy::parse(&text(lb, "/selection_policy/policy")?).ok()?,
        try_duration: text(lb, "/try_duration")?,
        fail_duration: text(checks, "/passive/fail_duration")?,
        active_health,
    };
    let renders_back =
        load_balancing_json(&balancing) == *lb && health_checks_json(&balancing) == *checks;
    renders_back.then_some(Some(balancing))
}

pub fn build_route(host: &str, upstreams: &[String], opts: &ProxyOptions) -> Value {
    let dials: Vec<Value> = upstreams.iter().map(|u| json!({ "dial": u })).collect();
    let mut proxy = json!({ "handler": "reverse_proxy", "upstreams": dials });
    if opts.streaming {
        proxy["flush_interval"] = json!(-1);
    }
    if let Some(balancing) = &opts.balancing {
        apply_balancing(&mut proxy, balancing);
    }
    let mut handle = Vec::new();
    if let Some(max) = opts.max_body_bytes {
        handle.push(json!({ "handler": "request_body", "max_size": max }));
    }
    handle.push(proxy);
    json!({
        "match": [{ "host": [host] }],
        "handle": handle,
        "terminal": true,
    })
}

fn route_options(route: &Value) -> Option<ProxyOptions> {
    let handle = route.get("handle")?;
    let mut found = Vec::new();
    handlers(handle, "reverse_proxy", &mut found);
    let [proxy] = found.as_slice() else {
        return None;
    };
    let mut bodies = Vec::new();
    handlers(handle, "request_body", &mut bodies);
    let max_body_bytes = match bodies.as_slice() {
        [] => None,
        [b] => Some(b.get("max_size")?.as_u64()?),
        _ => return None,
    };
    Some(ProxyOptions {
        streaming: proxy.get("flush_interval") == Some(&json!(-1)),
        max_body_bytes,
        balancing: read_balancing(proxy)?,
    })
}

fn has_inner_matchers(handle: &Value) -> bool {
    handle.as_array().into_iter().flatten().any(|h| {
        h.get("routes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .any(|r| has_matchers(r) || r.get("handle").is_some_and(has_inner_matchers))
    })
}

// True when build_route can reproduce the handle tree, so replacing it drops nothing.
fn rebuildable(route: &Value) -> bool {
    let Some(mut handle) = route.get("handle").and_then(Value::as_array) else {
        return false;
    };
    if let [sub] = handle.as_slice() {
        if sub.get("handler").and_then(Value::as_str) == Some("subroute") {
            let Some([inner]) = sub
                .get("routes")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
            else {
                return false;
            };
            if inner.get("match").is_some() {
                return false;
            }
            let Some(h) = inner.get("handle").and_then(Value::as_array) else {
                return false;
            };
            handle = h;
        }
    }
    let name = |h: &Value| h.get("handler").and_then(Value::as_str).map(str::to_owned);
    match handle.as_slice() {
        [p] => name(p).as_deref() == Some("reverse_proxy"),
        [b, p] => {
            name(b).as_deref() == Some("request_body")
                && name(p).as_deref() == Some("reverse_proxy")
        }
        _ => false,
    }
}

pub fn create_route(
    config: &mut Value,
    server: &str,
    host: &str,
    upstreams: &[String],
    opts: &ProxyOptions,
    replace: bool,
) -> Result<RouteEdit> {
    let pointer = routes_pointer(server);
    let existing = host_route(config, server, host)?.map(|(i, r)| (i, r.clone()));
    let route = build_route(host, upstreams, opts);
    let routes = routes_mut(config, server)?;
    if let Some((i, before)) = existing {
        let same = route_upstreams(&before).as_deref() == Some(upstreams)
            && route_options(&before).as_ref() == Some(opts);
        if same {
            let handle = before.get("handle").unwrap_or(&Value::Null);
            let extra = unmanaged_handlers(handle);
            let mut warnings = Vec::new();
            if !extra.is_empty() {
                warnings.push(format!(
                    "route for {host} has additional handlers not managed by route.create: [{}]",
                    extra.join(", ")
                ));
            }
            if has_inner_matchers(handle) {
                warnings.push(format!(
                    "route for {host} applies some handlers conditionally (inner matchers); result may not match the request"
                ));
            }
            return Ok(RouteEdit {
                action: RouteAction::Unchanged,
                index: i,
                changes: vec![],
                warnings,
            });
        }
        if !replace {
            bail!(
                "{host} already routes to {} with different settings; pass replace to overwrite",
                route_upstreams(&before).unwrap_or_default().join(", ")
            );
        }
        let others = other_hosts(&before, host);
        if !others.is_empty() {
            bail!(
                "the route for {host} also serves {}; split it before replacing",
                others.join(", ")
            );
        }
        if !rebuildable(&before) {
            bail!("route for {host} has extra handlers/matchers; edit it by hand");
        }
        routes[i] = route.clone();
        return Ok(RouteEdit {
            action: RouteAction::Updated,
            index: i,
            changes: vec![Change::new(
                format!("{pointer}/{i}"),
                Some(before),
                Some(route),
            )],
            warnings: vec![],
        });
    }
    let (at, warnings) = insertion_point(routes, host);
    routes.insert(at, route.clone());
    Ok(RouteEdit {
        action: RouteAction::Inserted,
        index: at,
        changes: vec![Change::new(format!("{pointer}/{at}"), None, Some(route))],
        warnings,
    })
}

fn routes_pointer(server: &str) -> String {
    format!("/apps/http/servers/{server}/routes")
}

pub fn host_route<'a>(
    config: &'a Value,
    server: &str,
    host: &str,
) -> Result<Option<(usize, &'a Value)>> {
    let routes = config
        .pointer(&routes_pointer(server))
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    if let Some(i) = routes.iter().position(|r| nested_mentions(r, host)) {
        bail!(
            "{host} is matched inside the subroute of route {i} (for example a wildcard site \
             block); change it there"
        );
    }
    let mentions: Vec<usize> = routes
        .iter()
        .enumerate()
        .filter(|(_, r)| mentions(r, host))
        .map(|(i, _)| i)
        .collect();
    match mentions.as_slice() {
        [] => Ok(None),
        [i] => {
            let r = &routes[*i];
            if !pure_host_matchers(r) {
                bail!(
                    "route {i} matches {host} together with other conditions (path, method, \
                     header, ...); change it by hand"
                );
            }
            if route_upstreams(r).is_none() {
                bail!("route {i} for {host} is not a reverse proxy; change it by hand");
            }
            Ok(Some((*i, r)))
        }
        many => bail!("routes {many:?} all match {host}; change them by hand"),
    }
}

pub enum BalancingRequest<'a> {
    Defaults(Option<&'a Balancing>),
    Chosen {
        balancing: &'a Balancing,
        replace: bool,
    },
}

impl BalancingRequest<'_> {
    fn new_route_balancing(&self) -> Option<&Balancing> {
        match self {
            BalancingRequest::Defaults(balancing) => *balancing,
            BalancingRequest::Chosen { balancing, .. } => Some(balancing),
        }
    }
}

fn rebalance(proxy: &mut Value, host: &str, request: &BalancingRequest) -> Result<()> {
    let has_balancing =
        proxy.get("load_balancing").is_some() || proxy.get("health_checks").is_some();
    let hand_tuned = read_balancing(proxy).is_none();
    match request {
        BalancingRequest::Defaults(None) => clear_balancing(proxy),
        BalancingRequest::Defaults(Some(_)) if has_balancing => {}
        BalancingRequest::Defaults(Some(defaults)) => apply_balancing(proxy, defaults),
        BalancingRequest::Chosen { replace: false, .. } if hand_tuned => {
            bail!("the route for {host} has hand-tuned balancing; pass replace to overwrite it")
        }
        BalancingRequest::Chosen { balancing, .. } => apply_balancing(proxy, balancing),
    }
    Ok(())
}

pub fn upsert_route(
    config: &mut Value,
    server: &str,
    host: &str,
    upstreams: &[String],
    balancing: BalancingRequest,
) -> Result<RouteEdit> {
    let dials: Vec<Value> = upstreams.iter().map(|u| json!({ "dial": u })).collect();
    let pointer = routes_pointer(server);
    let existing = host_route(config, server, host)?.map(|(i, r)| (i, r.clone()));
    let routes = routes_mut(config, server)?;
    if let Some((i, before)) = existing {
        let others = other_hosts(&before, host);
        if !others.is_empty() {
            bail!(
                "the route for {host} also serves {}; split it before setting upstreams",
                others.join(", ")
            );
        }
        let mut after = before.clone();
        let mut found = Vec::new();
        if let Some(handle) = after.get_mut("handle") {
            proxies_mut(handle, &mut found);
        }
        match found.as_mut_slice() {
            [only] => {
                only["upstreams"] = Value::Array(dials);
                rebalance(only, host, &balancing)?;
            }
            many => bail!(
                "the route for {host} has {} reverse_proxy handlers; refusing to rewrite them all",
                many.len()
            ),
        }
        if after == before {
            return Ok(RouteEdit {
                action: RouteAction::Unchanged,
                index: i,
                changes: vec![],
                warnings: vec![],
            });
        }
        routes[i] = after.clone();
        return Ok(RouteEdit {
            action: RouteAction::Updated,
            index: i,
            changes: vec![Change::new(
                format!("{pointer}/{i}"),
                Some(before),
                Some(after),
            )],
            warnings: vec![],
        });
    }
    let (at, warnings) = insertion_point(routes, host);
    let mut proxy = json!({ "handler": "reverse_proxy", "upstreams": dials });
    if let Some(balancing) = balancing.new_route_balancing() {
        apply_balancing(&mut proxy, balancing);
    }
    let route = json!({
        "match": [{ "host": [host] }],
        "handle": [proxy],
        "terminal": true,
    });
    routes.insert(at, route.clone());
    Ok(RouteEdit {
        action: RouteAction::Inserted,
        index: at,
        changes: vec![Change::new(format!("{pointer}/{at}"), None, Some(route))],
        warnings,
    })
}

pub fn delete_route(config: &mut Value, server: &str, host: &str) -> Result<RouteEdit> {
    let pointer = routes_pointer(server);
    let Some((i, before)) = host_route(config, server, host)?.map(|(i, r)| (i, r.clone())) else {
        bail!("no reverse-proxy route for host '{host}' on server '{server}'");
    };
    let routes = routes_mut(config, server)?;
    if other_hosts(&before, host).is_empty() {
        routes.remove(i);
        return Ok(RouteEdit {
            action: RouteAction::Removed,
            index: i,
            changes: vec![Change::new(format!("{pointer}/{i}"), Some(before), None)],
            warnings: vec![],
        });
    }
    let mut after = before.clone();
    if let Some(matchers) = after.get_mut("match").and_then(Value::as_array_mut) {
        for m in matchers.iter_mut() {
            if let Some(hosts) = m.get_mut("host").and_then(Value::as_array_mut) {
                hosts.retain(|h| !h.as_str().is_some_and(|h| h.eq_ignore_ascii_case(host)));
            }
        }
        matchers.retain(|m| {
            m.get("host")
                .and_then(Value::as_array)
                .is_some_and(|h| !h.is_empty())
        });
    }
    routes[i] = after.clone();
    Ok(RouteEdit {
        action: RouteAction::HostDropped,
        index: i,
        changes: vec![Change::new(
            format!("{pointer}/{i}"),
            Some(before),
            Some(after),
        )],
        warnings: vec![],
    })
}

fn routes_mut<'a>(config: &'a mut Value, server: &str) -> Result<&'a mut Vec<Value>> {
    let srv = config
        .pointer_mut(&format!("/apps/http/servers/{server}"))
        .and_then(Value::as_object_mut)
        .ok_or_else(|| anyhow!("no http server '{server}'"))?;
    srv.entry("routes")
        .or_insert_with(|| Value::Array(vec![]))
        .as_array_mut()
        .ok_or_else(|| anyhow!("apps.http.servers.{server}.routes is not a list"))
}

fn servers_map(config: &Value) -> Option<&Map<String, Value>> {
    config.get("apps")?.get("http")?.get("servers")?.as_object()
}

fn server_routes(srv: &Value) -> &[Value] {
    srv.get("routes")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn proxies(handle: &Value, out: &mut Vec<Value>) {
    handlers(handle, "reverse_proxy", out);
}

fn handlers(handle: &Value, name: &str, out: &mut Vec<Value>) {
    for h in handle.as_array().into_iter().flatten() {
        match h.get("handler").and_then(Value::as_str) {
            Some(n) if n == name => out.push(h.clone()),
            Some("subroute") => {
                for r in h
                    .get("routes")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some(inner) = r.get("handle") {
                        handlers(inner, name, out);
                    }
                }
            }
            _ => {}
        }
    }
}

fn unmanaged_handlers(handle: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for h in handle.as_array().into_iter().flatten() {
        match h.get("handler").and_then(Value::as_str) {
            Some("reverse_proxy" | "request_body") => {}
            Some("subroute") => {
                for r in h
                    .get("routes")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some(inner) = r.get("handle") {
                        out.extend(unmanaged_handlers(inner));
                    }
                }
            }
            Some(n) => out.push(n.to_string()),
            None => {}
        }
    }
    out
}

fn proxies_mut<'a>(handle: &'a mut Value, out: &mut Vec<&'a mut Value>) {
    for h in handle.as_array_mut().into_iter().flatten() {
        let kind = h.get("handler").and_then(Value::as_str).map(str::to_string);
        match kind.as_deref() {
            Some("reverse_proxy") => out.push(h),
            Some("subroute") => {
                for r in h
                    .get_mut("routes")
                    .and_then(Value::as_array_mut)
                    .into_iter()
                    .flatten()
                {
                    if let Some(inner) = r.get_mut("handle") {
                        proxies_mut(inner, out);
                    }
                }
            }
            _ => {}
        }
    }
}

pub fn route_upstreams(route: &Value) -> Option<Vec<String>> {
    let mut found = Vec::new();
    proxies(route.get("handle")?, &mut found);
    if found.is_empty() {
        return None;
    }
    Some(found.iter().flat_map(dials_of).collect())
}

pub fn route_hosts(route: &Value) -> Vec<String> {
    route
        .get("match")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| m.get("host").and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}

fn mentions(route: &Value, host: &str) -> bool {
    route_hosts(route)
        .iter()
        .any(|h| h.eq_ignore_ascii_case(host))
}

fn nested_mentions(route: &Value, host: &str) -> bool {
    route
        .get("handle")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|h| h.get("handler").and_then(Value::as_str) == Some("subroute"))
        .filter_map(|h| h.get("routes").and_then(Value::as_array))
        .flatten()
        .any(|r| mentions(r, host) || nested_mentions(r, host))
}

fn pure_host_matchers(route: &Value) -> bool {
    route
        .get("match")
        .and_then(Value::as_array)
        .is_some_and(|ms| {
            !ms.is_empty()
                && ms.iter().all(|m| {
                    m.as_object()
                        .is_some_and(|o| o.len() == 1 && o.get("host").is_some_and(Value::is_array))
                })
        })
}

fn other_hosts(route: &Value, host: &str) -> Vec<String> {
    route_hosts(route)
        .into_iter()
        .filter(|h| !h.eq_ignore_ascii_case(host))
        .collect()
}

fn has_matchers(route: &Value) -> bool {
    route
        .get("match")
        .and_then(Value::as_array)
        .is_some_and(|ms| !ms.is_empty())
}

/// With `conditional`, inner subroute matchers are ignored; otherwise only matcher-less inner routes count.
fn writes_response(route: &Value, conditional: bool) -> bool {
    route
        .get("handle")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|h| match h.get("handler").and_then(Value::as_str) {
            Some("reverse_proxy" | "static_response" | "file_server" | "error") => true,
            Some("subroute") => h
                .get("routes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .any(|r| (conditional || !has_matchers(r)) && writes_response(r, conditional)),
            _ => false,
        })
}

fn insertion_point(routes: &[Value], host: &str) -> (usize, Vec<String>) {
    let at = routes
        .iter()
        .position(|r| shadows(r, host))
        .unwrap_or(routes.len());
    let warnings = routes[..at]
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            !has_matchers(r)
                && r.get("terminal").and_then(Value::as_bool) != Some(true)
                && writes_response(r, true)
        })
        .map(|(i, _)| {
            format!("route {i} conditionally handles all hosts; new route placed after it")
        })
        .collect();
    (at, warnings)
}

fn shadows(route: &Value, host: &str) -> bool {
    let matchers = route
        .get("match")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    // A matcher-less route that writes a response ends the chain for every host even without `terminal`.
    if route.get("terminal").and_then(Value::as_bool) != Some(true) {
        return matchers.is_empty() && writes_response(route, false);
    }
    matchers.is_empty()
        || matchers.iter().any(|m| {
            m.as_object().is_some_and(|o| {
                o.len() == 1
                    && o.get("host")
                        .and_then(Value::as_array)
                        .is_some_and(|hosts| {
                            hosts
                                .iter()
                                .filter_map(Value::as_str)
                                .any(|p| host_matches(p, host))
                        })
            })
        })
}

fn join_or_none(names: &[String]) -> String {
    if names.is_empty() {
        "none".to_string()
    } else {
        names.join(", ")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn sample() -> Value {
        json!({
            "apps": { "http": { "servers": {
                "srv0": { "listen": [":443"], "routes": [
                    {
                        "match": [{ "host": ["a.example.com"] }],
                        "handle": [{ "handler": "reverse_proxy",
                                     "upstreams": [{ "dial": "10.0.0.5:8080" }] }],
                        "terminal": true
                    },
                    {
                        "match": [{ "host": ["static.example.com"] }],
                        "handle": [{ "handler": "file_server" }]
                    }
                ]}
            }}}
        })
    }

    fn caddyfile_style() -> Value {
        json!({
            "apps": { "http": { "servers": {
                "srv0": { "listen": [":443"], "routes": [
                    {
                        "match": [{ "host": ["gitea.scottkey.me"] }],
                        "handle": [{ "handler": "subroute", "routes": [
                            { "handle": [{ "handler": "reverse_proxy",
                                           "upstreams": [{ "dial": "10.0.0.20:3000" }] }] }
                        ]}],
                        "terminal": true
                    },
                    {
                        "match": [{ "host": ["a.scottkey.me", "b.scottkey.me"] }],
                        "handle": [{ "handler": "subroute", "routes": [
                            { "handle": [{ "handler": "reverse_proxy",
                                           "upstreams": [{ "dial": "10.0.0.21:80" }] }] }
                        ]}],
                        "terminal": true
                    },
                    {
                        "match": [{ "host": ["*.scottkey.me"] }],
                        "handle": [{ "handler": "subroute", "routes": [
                            { "match": [{ "host": ["jelly.scottkey.me"] }],
                              "handle": [{ "handler": "reverse_proxy",
                                           "upstreams": [{ "dial": "10.0.0.30:8096" }] }] },
                            { "handle": [{ "handler": "static_response", "abort": true }] }
                        ]}],
                        "terminal": true
                    }
                ]}
            }}}
        })
    }

    pub(crate) fn adapted() -> Value {
        json!({
            "apps": {
                "http": { "servers": { "srv0": { "listen": [":443"], "routes": [
                    {
                        "match": [{ "host": ["home.scottkey.me"] }],
                        "handle": [{ "handler": "subroute", "routes": [
                            { "handle": [
                                { "handler": "headers", "response": { "set": {
                                    "Strict-Transport-Security": ["max-age=31536000"] } } },
                                { "encodings": { "gzip": {}, "zstd": {} },
                                  "handler": "encode", "prefer": ["zstd", "gzip"] },
                                { "handler": "reverse_proxy",
                                  "upstreams": [{ "dial": "10.0.0.40:8123" }] }
                            ]}
                        ]}],
                        "terminal": true
                    },
                    {
                        "match": [{ "host": ["admin.scottkey.me"] }],
                        "handle": [{ "handler": "subroute", "routes": [
                            { "match": [{ "not": [{ "remote_ip": { "ranges": ["10.0.0.0/8"] } }] }],
                              "handle": [{ "handler": "static_response", "status_code": 403 }],
                              "terminal": true },
                            { "handle": [{ "handler": "reverse_proxy",
                                           "upstreams": [{ "dial": "10.0.0.41:9000" }] }] }
                        ]}],
                        "terminal": true
                    },
                    {
                        "match": [{ "host": ["app.scottkey.me"] }],
                        "handle": [{ "handler": "subroute", "routes": [
                            { "group": "group2", "match": [{ "path": ["/api/*"] }],
                              "handle": [{ "handler": "subroute", "routes": [
                                  { "handle": [{ "handler": "reverse_proxy",
                                                 "upstreams": [{ "dial": "10.0.0.42:8080" }] }] }
                              ]}] },
                            { "group": "group2",
                              "handle": [{ "handler": "subroute", "routes": [
                                  { "handle": [{ "handler": "reverse_proxy",
                                                 "upstreams": [{ "dial": "10.0.0.42:3000" }] }] }
                              ]}] }
                        ]}],
                        "terminal": true
                    },
                    {
                        "match": [{ "host": ["gitea.scottkey.me"] }],
                        "handle": [{ "handler": "subroute", "routes": [
                            { "match": [{
                                "path_regexp": { "name": "lfs", "pattern": "^/.*\\.git/info/lfs/.*$" },
                                "header": { "Accept": ["application/vnd.git-lfs+json"] } }],
                              "handle": [{ "handler": "request_body", "max_size": 1073741824 }] },
                            { "handle": [{ "handler": "reverse_proxy",
                                           "upstreams": [{ "dial": "10.0.0.20:3000" }] }] }
                        ]}],
                        "terminal": true
                    },
                    {
                        "match": [{ "host": ["caddy.scottkey.me"] }],
                        "handle": [{ "handler": "subroute", "routes": [
                            { "match": [{ "remote_ip": { "ranges": ["10.0.0.0/8"] },
                                          "header": { "Authorization": ["Bearer *"] } }],
                              "handle": [{ "handler": "reverse_proxy",
                                           "upstreams": [{ "dial": "127.0.0.1:2019" }] }],
                              "terminal": true },
                            { "handle": [{ "handler": "static_response", "status_code": 401 }] }
                        ]}],
                        "terminal": true
                    }
                ]}}},
                "tls": { "automation": { "policies": [
                    { "issuers": [{ "module": "acme", "challenges": { "dns": { "provider":
                        { "name": "cloudflare", "api_token": "{env.CF_API_TOKEN}" } } } }] }
                ]}}
            }
        })
    }

    fn routes(cfg: &Value) -> &Vec<Value> {
        cfg["apps"]["http"]["servers"]["srv0"]["routes"]
            .as_array()
            .unwrap()
    }

    #[test]
    fn list_attributes_nested_matchers_to_their_own_hosts() {
        let listed = list_routes(&caddyfile_style());
        let find = |h: &str| {
            listed
                .iter()
                .find(|r| r.hosts == vec![h.to_string()])
                .unwrap()
                .clone()
        };
        assert_eq!(find("gitea.scottkey.me").upstreams, vec!["10.0.0.20:3000"]);
        assert!(!find("gitea.scottkey.me").nested);
        let jelly = find("jelly.scottkey.me");
        assert_eq!(jelly.upstreams, vec!["10.0.0.30:8096"]);
        assert!(jelly.nested);
        assert!(listed
            .iter()
            .all(|r| r.hosts != vec!["*.scottkey.me".to_string()]));
    }

    #[test]
    fn choose_server_picks_sole_and_rejects_missing() {
        let cfg = sample();
        assert_eq!(choose_server(&cfg, None).unwrap(), "srv0");
        assert_eq!(choose_server(&cfg, Some("srv0")).unwrap(), "srv0");
        assert!(choose_server(&cfg, Some("nope")).is_err());
        assert!(choose_server(&json!({}), None).is_err());
    }

    #[test]
    fn upsert_updates_existing_host_in_place() {
        let mut cfg = sample();
        let e = upsert_route(
            &mut cfg,
            "srv0",
            "a.example.com",
            &["10.0.0.9:80".into()],
            BalancingRequest::Defaults(None),
        )
        .unwrap();
        assert_eq!(e.action, RouteAction::Updated);
        assert_eq!(e.index, 0);
        assert_eq!(routes(&cfg).len(), 2);
        assert_eq!(
            route_upstreams(&routes(&cfg)[0]).unwrap(),
            vec!["10.0.0.9:80"]
        );
        assert_eq!(e.changes[0].path, "/apps/http/servers/srv0/routes/0");
    }

    #[test]
    fn subroute_proxy_is_updated() {
        let mut cfg = caddyfile_style();
        upsert_route(
            &mut cfg,
            "srv0",
            "gitea.scottkey.me",
            &["10.0.0.22:3000".into()],
            BalancingRequest::Defaults(None),
        )
        .unwrap();
        assert_eq!(
            routes(&cfg)[0]["handle"][0]["routes"][0]["handle"][0]["upstreams"],
            json!([{ "dial": "10.0.0.22:3000" }])
        );
    }

    #[test]
    fn new_host_is_inserted_before_a_shadowing_wildcard() {
        let mut cfg = caddyfile_style();
        let e = upsert_route(
            &mut cfg,
            "srv0",
            "orca.scottkey.me",
            &["10.0.0.6:12000".into()],
            BalancingRequest::Defaults(None),
        )
        .unwrap();
        assert_eq!(e.action, RouteAction::Inserted);
        assert_eq!(e.index, 2);
        assert_eq!(route_hosts(&routes(&cfg)[2]), vec!["orca.scottkey.me"]);
        assert_eq!(route_hosts(&routes(&cfg)[3]), vec!["*.scottkey.me"]);
        assert!(e.changes[0].before.is_none());
    }

    #[test]
    fn new_host_is_inserted_before_a_catch_all() {
        let mut cfg = sample();
        cfg["apps"]["http"]["servers"]["srv0"]["routes"]
            .as_array_mut()
            .unwrap()
            .insert(
                1,
                json!({"handle": [{"handler": "file_server"}], "terminal": true}),
            );
        let e = upsert_route(
            &mut cfg,
            "srv0",
            "b.example.com",
            &["10.0.0.7:80".into()],
            BalancingRequest::Defaults(None),
        )
        .unwrap();
        assert_eq!(e.index, 1);
    }

    #[test]
    fn non_terminal_middleware_and_guarded_routes_stay_ahead() {
        let mut cfg = caddyfile_style();
        let rs = cfg["apps"]["http"]["servers"]["srv0"]["routes"]
            .as_array_mut()
            .unwrap();
        rs.insert(0, json!({"handle": [{"handler": "headers"}]}));
        rs.insert(
            1,
            json!({
                "match": [{"remote_ip": {"ranges": ["10.0.0.0/8"]}}],
                "handle": [{"handler": "static_response", "status_code": 403}],
                "terminal": true
            }),
        );
        let e = upsert_route(
            &mut cfg,
            "srv0",
            "orca.scottkey.me",
            &["10.0.0.6:12000".into()],
            BalancingRequest::Defaults(None),
        )
        .unwrap();
        assert_eq!(e.index, 4);
        let rs = routes(&cfg);
        assert_eq!(rs[0]["handle"][0]["handler"], "headers");
        assert!(rs[1]["match"][0].get("remote_ip").is_some());
        assert_eq!(route_hosts(&rs[4]), vec!["orca.scottkey.me"]);
        assert_eq!(route_hosts(&rs[5]), vec!["*.scottkey.me"]);
    }

    #[test]
    fn non_terminal_matcherless_proxy_catch_all_shadows() {
        let mut cfg = sample();
        cfg["apps"]["http"]["servers"]["srv0"]["routes"]
            .as_array_mut()
            .unwrap()
            .insert(
                1,
                json!({"handle": [{"handler": "subroute", "routes": [
                    {"handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": "x:1"}]}]}
                ]}]}),
            );
        let e = upsert_route(
            &mut cfg,
            "srv0",
            "b.example.com",
            &["10.0.0.7:80".into()],
            BalancingRequest::Defaults(None),
        )
        .unwrap();
        assert_eq!(e.index, 1);
        assert_eq!(route_hosts(&routes(&cfg)[1]), vec!["b.example.com"]);
    }

    #[test]
    fn non_terminal_route_with_conditional_proxy_does_not_shadow() {
        let mut cfg = sample();
        cfg["apps"]["http"]["servers"]["srv0"]["routes"] = json!([
            {"handle": [
                {"handler": "headers"},
                {"handler": "subroute", "routes": [
                    {"match": [{"path": ["/api/*"]}],
                     "handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": "x:1"}]}]}
                ]}
            ]}
        ]);
        let e = upsert_route(
            &mut cfg,
            "srv0",
            "b.example.com",
            &["10.0.0.7:80".into()],
            BalancingRequest::Defaults(None),
        )
        .unwrap();
        assert_eq!(e.index, 1);
        assert_eq!(route_hosts(&routes(&cfg)[1]), vec!["b.example.com"]);
        assert_eq!(
            e.warnings,
            vec!["route 0 conditionally handles all hosts; new route placed after it"]
        );
    }

    #[test]
    fn non_terminal_matcherless_error_route_shadows() {
        let mut cfg = sample();
        cfg["apps"]["http"]["servers"]["srv0"]["routes"]
            .as_array_mut()
            .unwrap()
            .insert(
                1,
                json!({"handle": [{"handler": "error", "status_code": 503}]}),
            );
        let e = upsert_route(
            &mut cfg,
            "srv0",
            "b.example.com",
            &["10.0.0.7:80".into()],
            BalancingRequest::Defaults(None),
        )
        .unwrap();
        assert_eq!(e.index, 1);
        assert_eq!(route_hosts(&routes(&cfg)[1]), vec!["b.example.com"]);
    }

    #[test]
    fn missing_routes_array_is_created() {
        let mut cfg = json!({"apps": {"http": {"servers": {"srv0": {"listen": [":443"]}}}}});
        let e = upsert_route(
            &mut cfg,
            "srv0",
            "b.example.com",
            &["10.0.0.7:80".into()],
            BalancingRequest::Defaults(None),
        )
        .unwrap();
        assert_eq!(e.index, 0);
        assert_eq!(routes(&cfg).len(), 1);
    }

    #[test]
    fn upsert_is_idempotent() {
        let mut cfg = sample();
        upsert_route(
            &mut cfg,
            "srv0",
            "b.example.com",
            &["10.0.0.7:80".into()],
            BalancingRequest::Defaults(None),
        )
        .unwrap();
        let once = cfg.clone();
        let e = upsert_route(
            &mut cfg,
            "srv0",
            "B.example.com",
            &["10.0.0.7:80".into()],
            BalancingRequest::Defaults(None),
        )
        .unwrap();
        assert_eq!(e.action, RouteAction::Unchanged);
        assert!(e.changes.is_empty());
        assert_eq!(cfg, once);
    }

    #[test]
    fn upsert_refuses_shared_multi_proxy_or_non_proxy_routes() {
        let e = upsert_route(
            &mut caddyfile_style(),
            "srv0",
            "a.scottkey.me",
            &["x:1".into()],
            BalancingRequest::Defaults(None),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("b.scottkey.me"), "{e}");
        let mut cfg = caddyfile_style();
        let sub = &mut cfg["apps"]["http"]["servers"]["srv0"]["routes"][0]["handle"][0]["routes"];
        let extra = sub[0].clone();
        sub.as_array_mut().unwrap().push(extra);
        let e = upsert_route(
            &mut cfg,
            "srv0",
            "gitea.scottkey.me",
            &["x:1".into()],
            BalancingRequest::Defaults(None),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("2 reverse_proxy handlers"), "{e}");
        let e = upsert_route(
            &mut sample(),
            "srv0",
            "static.example.com",
            &["x:1".into()],
            BalancingRequest::Defaults(None),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("not a reverse proxy"), "{e}");
    }

    fn with_matchers(m: Value) -> Value {
        let mut cfg = sample();
        cfg["apps"]["http"]["servers"]["srv0"]["routes"][0]["match"] = m;
        cfg
    }

    #[test]
    fn routes_with_extra_conditions_are_refused_for_upsert_and_delete() {
        for m in [
            json!([{ "host": ["a.example.com"], "path": ["/api/*"] }]),
            json!([{ "host": ["a.example.com"] }, { "method": ["GET"] }]),
            json!([{ "host": ["a.example.com"], "header": {"X": ["1"]} }]),
        ] {
            let mut cfg = with_matchers(m.clone());
            let before = cfg.clone();
            let e = upsert_route(
                &mut cfg,
                "srv0",
                "a.example.com",
                &["x:1".into()],
                BalancingRequest::Defaults(None),
            )
            .unwrap_err()
            .to_string();
            assert!(e.contains("other conditions"), "{m}: {e}");
            let e = delete_route(&mut cfg, "srv0", "a.example.com")
                .unwrap_err()
                .to_string();
            assert!(e.contains("other conditions"), "{m}: {e}");
            assert_eq!(cfg, before);
        }
    }

    #[test]
    fn nested_host_matchers_are_refused_for_upsert_and_delete() {
        let mut cfg = caddyfile_style();
        let e = upsert_route(
            &mut cfg,
            "srv0",
            "jelly.scottkey.me",
            &["x:1".into()],
            BalancingRequest::Defaults(None),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("subroute of route 2"), "{e}");
        let e = delete_route(&mut cfg, "srv0", "jelly.scottkey.me")
            .unwrap_err()
            .to_string();
        assert!(e.contains("subroute of route 2"), "{e}");
    }

    #[test]
    fn delete_removes_an_exclusive_route() {
        let mut cfg = sample();
        let e = delete_route(&mut cfg, "srv0", "a.example.com").unwrap();
        assert_eq!(e.action, RouteAction::Removed);
        assert_eq!(routes(&cfg).len(), 1);
        assert!(e.changes[0].after.is_none());
        assert!(delete_route(&mut sample(), "srv0", "missing.example.com").is_err());
    }

    #[test]
    fn delete_of_a_shared_route_only_drops_the_host() {
        let mut cfg = caddyfile_style();
        let e = delete_route(&mut cfg, "srv0", "A.scottkey.me").unwrap();
        assert_eq!(e.action, RouteAction::HostDropped);
        assert_eq!(route_hosts(&routes(&cfg)[1]), vec!["b.scottkey.me"]);
        assert_eq!(
            route_upstreams(&routes(&cfg)[1]).unwrap(),
            vec!["10.0.0.21:80"]
        );
    }

    #[test]
    fn delete_drops_an_emptied_host_matcher_set() {
        let mut cfg =
            with_matchers(json!([{ "host": ["a.example.com"] }, { "host": ["c.example.com"] }]));
        delete_route(&mut cfg, "srv0", "a.example.com").unwrap();
        assert_eq!(
            routes(&cfg)[0]["match"],
            json!([{ "host": ["c.example.com"] }])
        );
    }

    #[test]
    fn listed_dials_never_show_userinfo() {
        let mut cfg = sample();
        cfg["apps"]["http"]["servers"]["srv0"]["routes"][0]["handle"][0]["upstreams"] =
            json!([{ "dial": "user:pw@10.0.0.5:8080" }]);
        assert_eq!(
            list_routes(&cfg)[0].upstreams,
            vec![format!("{}@10.0.0.5:8080", plugin_toolkit::scrub::REDACTED)]
        );
    }

    fn split_servers() -> Value {
        json!({
            "apps": { "http": { "servers": {
                "srv0": { "listen": [":80"], "routes": [] },
                "srv1": { "listen": [":443"], "routes": [] }
            }}}
        })
    }

    #[test]
    fn https_server_prefers_the_443_listener() {
        assert_eq!(https_server(&split_servers(), None).unwrap(), "srv1");
        assert_eq!(
            https_server(&split_servers(), Some("srv0")).unwrap(),
            "srv0"
        );
        assert_eq!(https_server(&sample(), None).unwrap(), "srv0");
        let mut two = split_servers();
        two["apps"]["http"]["servers"]["srv0"]["listen"] = json!([":443"]);
        assert!(https_server(&two, None).is_err());
    }

    #[test]
    fn https_server_matches_port_ranges_and_ipv6() {
        let mut cfg = split_servers();
        cfg["apps"]["http"]["servers"]["srv1"]["listen"] = json!(["tcp/:443-444"]);
        assert_eq!(https_server(&cfg, None).unwrap(), "srv1");
        cfg["apps"]["http"]["servers"]["srv1"]["listen"] = json!(["[::]:443"]);
        assert_eq!(https_server(&cfg, None).unwrap(), "srv1");
        assert!(listens_on_443("tcp/[::1]:440-450"));
        assert!(!listens_on_443("localhost"));
    }

    #[test]
    fn https_server_falls_back_to_the_sole_non_443_server() {
        let cfg = json!({"apps": {"http": {"servers": {"srv0": {"listen": [":8080"]}}}}});
        assert_eq!(https_server(&cfg, None).unwrap(), "srv0");
    }

    #[test]
    fn https_server_errors_when_none_of_several_listen_on_443() {
        let mut cfg = split_servers();
        cfg["apps"]["http"]["servers"]["srv1"]["listen"] = json!([":8443"]);
        let err = https_server(&cfg, None).unwrap_err().to_string();
        assert!(err.contains("no http server listens on :443"), "{err}");
        assert!(err.contains("srv0") && err.contains("srv1"), "{err}");
    }

    #[test]
    fn create_inserts_with_options() {
        let mut cfg = caddyfile_style();
        let opts = ProxyOptions {
            streaming: true,
            max_body_bytes: Some(1024),
            balancing: None,
        };
        let e = create_route(
            &mut cfg,
            "srv0",
            "llm.scottkey.me",
            &["10.0.0.6:8000".into()],
            &opts,
            false,
        )
        .unwrap();
        assert_eq!(e.action, RouteAction::Inserted);
        assert_eq!(e.index, 2);
        let r = &routes(&cfg)[2];
        assert_eq!(
            r["handle"][0],
            json!({"handler": "request_body", "max_size": 1024})
        );
        assert_eq!(r["handle"][1]["flush_interval"], json!(-1));
        assert_eq!(route_hosts(&routes(&cfg)[3]), vec!["*.scottkey.me"]);
    }

    fn orca_daemons() -> Vec<String> {
        ["10.0.0.6:12000", "10.0.0.7:12000", "10.0.0.8:12000"]
            .map(String::from)
            .to_vec()
    }

    fn preferred_order() -> Balancing {
        Balancing {
            policy: LbPolicy::First,
            try_duration: "5s".into(),
            fail_duration: "30s".into(),
            active_health: Some(ActiveHealth {
                uri: "/api/health".into(),
                interval: "10s".into(),
                timeout: "3s".into(),
            }),
        }
    }

    fn with_balancing(balancing: Balancing) -> ProxyOptions {
        ProxyOptions {
            balancing: Some(balancing),
            ..ProxyOptions::default()
        }
    }

    fn proxy_of(route: &Value) -> &Value {
        &route["handle"][0]
    }

    #[test]
    fn build_route_renders_preferred_order_with_health_checks() {
        let route = build_route(
            "orca.scottkey.me",
            &orca_daemons(),
            &with_balancing(preferred_order()),
        );
        let proxy = proxy_of(&route);
        assert_eq!(
            proxy["load_balancing"],
            json!({ "selection_policy": { "policy": "first" }, "try_duration": "5s" })
        );
        assert_eq!(
            proxy["health_checks"],
            json!({
                "active": { "uri": "/api/health", "interval": "10s", "timeout": "3s" },
                "passive": { "fail_duration": "30s" },
            })
        );
        let dials: Vec<&str> = proxy["upstreams"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u["dial"].as_str().unwrap())
            .collect();
        assert_eq!(dials, orca_daemons());
    }

    #[test]
    fn build_route_renders_every_policy_name() {
        for (policy, name) in [
            (LbPolicy::First, "first"),
            (LbPolicy::RoundRobin, "round_robin"),
            (LbPolicy::Random, "random"),
            (LbPolicy::LeastConn, "least_conn"),
            (LbPolicy::IpHash, "ip_hash"),
        ] {
            let balancing = Balancing {
                policy,
                ..preferred_order()
            };
            let route = build_route("a.example.com", &orca_daemons(), &with_balancing(balancing));
            assert_eq!(
                proxy_of(&route)["load_balancing"]["selection_policy"]["policy"],
                json!(name)
            );
            assert_eq!(LbPolicy::parse(name).unwrap(), policy);
        }
        assert!(LbPolicy::parse("weighted").is_err());
    }

    #[test]
    fn build_route_without_active_health_keeps_only_passive_checks() {
        let balancing = Balancing {
            active_health: None,
            ..preferred_order()
        };
        let route = build_route("a.example.com", &orca_daemons(), &with_balancing(balancing));
        assert_eq!(
            proxy_of(&route)["health_checks"],
            json!({ "passive": { "fail_duration": "30s" } })
        );
    }

    #[test]
    fn build_route_without_balancing_leaves_caddy_defaults() {
        let route = build_route("a.example.com", &orca_daemons(), &ProxyOptions::default());
        assert!(proxy_of(&route).get("load_balancing").is_none());
        assert!(proxy_of(&route).get("health_checks").is_none());
    }

    #[test]
    fn create_with_the_same_balancing_is_a_no_op() {
        let mut cfg = sample();
        let opts = with_balancing(preferred_order());
        create_route(
            &mut cfg,
            "srv0",
            "orca.example.com",
            &orca_daemons(),
            &opts,
            false,
        )
        .unwrap();
        let once = cfg.clone();
        let e = create_route(
            &mut cfg,
            "srv0",
            "orca.example.com",
            &orca_daemons(),
            &opts,
            false,
        )
        .unwrap();
        assert_eq!(e.action, RouteAction::Unchanged);
        assert_eq!(cfg, once);
    }

    #[test]
    fn create_with_different_balancing_needs_replace() {
        let mut cfg = sample();
        let opts = with_balancing(preferred_order());
        create_route(
            &mut cfg,
            "srv0",
            "orca.example.com",
            &orca_daemons(),
            &opts,
            false,
        )
        .unwrap();
        let longer_retry = with_balancing(Balancing {
            try_duration: "10s".into(),
            ..preferred_order()
        });
        let refused = create_route(
            &mut cfg,
            "srv0",
            "orca.example.com",
            &orca_daemons(),
            &longer_retry,
            false,
        );
        assert!(refused.unwrap_err().to_string().contains("replace"));
        let e = create_route(
            &mut cfg,
            "srv0",
            "orca.example.com",
            &orca_daemons(),
            &longer_retry,
            true,
        )
        .unwrap();
        assert_eq!(e.action, RouteAction::Updated);
    }

    #[test]
    fn create_with_replace_applies_a_new_order() {
        let mut cfg = sample();
        let opts = with_balancing(preferred_order());
        create_route(
            &mut cfg,
            "srv0",
            "orca.example.com",
            &orca_daemons(),
            &opts,
            false,
        )
        .unwrap();
        let mut reordered = orca_daemons();
        reordered.rotate_left(1);
        assert!(create_route(
            &mut cfg,
            "srv0",
            "orca.example.com",
            &reordered,
            &opts,
            false
        )
        .is_err());
        let e = create_route(
            &mut cfg,
            "srv0",
            "orca.example.com",
            &reordered,
            &opts,
            true,
        )
        .unwrap();
        assert_eq!(e.action, RouteAction::Updated);
        let route = &routes(&cfg)[e.index];
        assert_eq!(route_upstreams(route).unwrap(), reordered);
        assert_eq!(route_options(route), Some(opts));
    }

    #[test]
    fn hand_tuned_balancing_is_not_mistaken_for_ours() {
        let mut route = build_route(
            "a.example.com",
            &orca_daemons(),
            &with_balancing(preferred_order()),
        );
        route["handle"][0]["load_balancing"]["retries"] = json!(3);
        assert_eq!(route_options(&route), None);
    }

    #[test]
    fn upsert_applies_balancing_to_new_and_existing_routes() {
        let mut cfg = sample();
        let balancing = preferred_order();
        upsert_route(
            &mut cfg,
            "srv0",
            "a.example.com",
            &orca_daemons(),
            BalancingRequest::Defaults(Some(&balancing)),
        )
        .unwrap();
        upsert_route(
            &mut cfg,
            "srv0",
            "new.example.com",
            &orca_daemons(),
            BalancingRequest::Defaults(Some(&balancing)),
        )
        .unwrap();
        for host in ["a.example.com", "new.example.com"] {
            let (_, route) = host_route(&cfg, "srv0", host).unwrap().unwrap();
            assert_eq!(
                route_options(route).unwrap().balancing.as_ref(),
                Some(&balancing),
                "{host}"
            );
        }
        let e = upsert_route(
            &mut cfg,
            "srv0",
            "a.example.com",
            &orca_daemons(),
            BalancingRequest::Defaults(Some(&balancing)),
        )
        .unwrap();
        assert_eq!(e.action, RouteAction::Unchanged);
    }

    fn hand_tuned_route(cfg: &mut Value) -> usize {
        upsert_route(
            cfg,
            "srv0",
            "new.example.com",
            &orca_daemons(),
            BalancingRequest::Defaults(Some(&preferred_order())),
        )
        .unwrap();
        let (index, _) = host_route(cfg, "srv0", "new.example.com").unwrap().unwrap();
        let proxy = &mut routes_mut(cfg, "srv0").unwrap()[index]["handle"][0];
        proxy["load_balancing"]["selection_policy"]["policy"] = json!("round_robin");
        proxy["load_balancing"]["retries"] = json!(3);
        proxy["health_checks"]["active"] = json!({ "uri": "/health", "port": 9000 });
        index
    }

    #[test]
    fn set_without_options_keeps_hand_tuned_balancing() {
        let mut cfg = sample();
        hand_tuned_route(&mut cfg);
        let tuned = cfg.clone();
        let e = upsert_route(
            &mut cfg,
            "srv0",
            "new.example.com",
            &orca_daemons(),
            BalancingRequest::Defaults(Some(&preferred_order())),
        )
        .unwrap();
        assert_eq!(e.action, RouteAction::Unchanged);
        assert_eq!(cfg, tuned);
    }

    #[test]
    fn set_with_options_over_hand_tuned_balancing_needs_replace() {
        let mut cfg = sample();
        let index = hand_tuned_route(&mut cfg);
        let chosen = Balancing {
            try_duration: "10s".into(),
            ..preferred_order()
        };
        let refused = upsert_route(
            &mut cfg,
            "srv0",
            "new.example.com",
            &orca_daemons(),
            BalancingRequest::Chosen {
                balancing: &chosen,
                replace: false,
            },
        );
        assert!(refused.unwrap_err().to_string().contains("replace"));
        upsert_route(
            &mut cfg,
            "srv0",
            "new.example.com",
            &orca_daemons(),
            BalancingRequest::Chosen {
                balancing: &chosen,
                replace: true,
            },
        )
        .unwrap();
        let route = &routes(&cfg)[index];
        assert_eq!(route_options(route).unwrap().balancing, Some(chosen));
    }

    #[test]
    fn set_gives_a_route_without_balancing_the_defaults() {
        let mut cfg = sample();
        let defaults = preferred_order();
        let e = upsert_route(
            &mut cfg,
            "srv0",
            "a.example.com",
            &orca_daemons(),
            BalancingRequest::Defaults(Some(&defaults)),
        )
        .unwrap();
        let route = &routes(&cfg)[e.index];
        assert_eq!(route_options(route).unwrap().balancing, Some(defaults));
    }

    #[test]
    fn shrinking_to_one_upstream_drops_balancing() {
        let mut cfg = sample();
        let single = vec!["10.0.0.5:8080".to_string()];
        upsert_route(
            &mut cfg,
            "srv0",
            "new.example.com",
            &orca_daemons(),
            BalancingRequest::Defaults(Some(&preferred_order())),
        )
        .unwrap();
        let shrunk = upsert_route(
            &mut cfg,
            "srv0",
            "new.example.com",
            &single,
            BalancingRequest::Defaults(None),
        )
        .unwrap();
        assert_eq!(shrunk.action, RouteAction::Updated);

        let mut fresh = sample();
        upsert_route(
            &mut fresh,
            "srv0",
            "new.example.com",
            &single,
            BalancingRequest::Defaults(None),
        )
        .unwrap();
        assert_eq!(cfg, fresh);

        let rerun = upsert_route(
            &mut cfg,
            "srv0",
            "new.example.com",
            &single,
            BalancingRequest::Defaults(None),
        )
        .unwrap();
        assert_eq!(rerun.action, RouteAction::Unchanged);
    }

    #[test]
    fn create_is_idempotent_including_caddyfile_routes() {
        let mut cfg = sample();
        let opts = ProxyOptions::default();
        let e = create_route(
            &mut cfg,
            "srv0",
            "a.example.com",
            &["10.0.0.5:8080".into()],
            &opts,
            false,
        )
        .unwrap();
        assert_eq!(e.action, RouteAction::Unchanged);
        assert!(e.warnings.is_empty());
        assert_eq!(cfg, sample());
        let mut cfg = caddyfile_style();
        let e = create_route(
            &mut cfg,
            "srv0",
            "gitea.scottkey.me",
            &["10.0.0.20:3000".into()],
            &opts,
            false,
        )
        .unwrap();
        assert_eq!(e.action, RouteAction::Unchanged);
        assert_eq!(cfg, caddyfile_style());
    }

    #[test]
    fn create_warns_about_unmanaged_handlers_on_an_unchanged_route() {
        let mut cfg = sample();
        let opts = ProxyOptions::default();
        let mut route = build_route("x.example.com", &["10.0.0.9:80".into()], &opts);
        route["handle"]
            .as_array_mut()
            .unwrap()
            .insert(0, json!({"handler": "headers"}));
        routes_mut(&mut cfg, "srv0").unwrap().insert(0, route);
        let before = cfg.clone();
        let e = create_route(
            &mut cfg,
            "srv0",
            "x.example.com",
            &["10.0.0.9:80".into()],
            &opts,
            false,
        )
        .unwrap();
        assert_eq!(e.action, RouteAction::Unchanged);
        assert_eq!(cfg, before);
        assert_eq!(
            e.warnings,
            vec![
                "route for x.example.com has additional handlers not managed by route.create: [headers]"
            ]
        );
    }

    #[test]
    fn create_warns_when_an_unchanged_route_has_inner_matchers() {
        let warning = |host: &str| {
            format!(
                "route for {host} applies some handlers conditionally (inner matchers); result may not match the request"
            )
        };
        let mut cfg = adapted();
        let before = cfg.clone();
        let opts = ProxyOptions {
            streaming: false,
            max_body_bytes: Some(1073741824),
            balancing: None,
        };
        let e = create_route(
            &mut cfg,
            "srv0",
            "gitea.scottkey.me",
            &["10.0.0.20:3000".into()],
            &opts,
            false,
        )
        .unwrap();
        assert_eq!(e.action, RouteAction::Unchanged);
        assert_eq!(e.warnings, vec![warning("gitea.scottkey.me")]);
        assert_eq!(cfg, before);
        let mut cfg = subroute_site(
            "lan.scottkey.me",
            json!([
                { "match": [{ "remote_ip": { "ranges": ["10.0.0.0/8"] } }],
                  "handle": [{ "handler": "reverse_proxy", "upstreams": [{ "dial": "10.0.0.40:80" }] }] }
            ]),
        );
        let e = create_route(
            &mut cfg,
            "srv0",
            "lan.scottkey.me",
            &["10.0.0.40:80".into()],
            &ProxyOptions::default(),
            false,
        )
        .unwrap();
        assert_eq!(e.action, RouteAction::Unchanged);
        assert_eq!(e.warnings, vec![warning("lan.scottkey.me")]);
    }

    #[test]
    fn create_ignores_an_empty_inner_match() {
        let mut cfg = subroute_site(
            "lan.scottkey.me",
            json!([
                { "match": [],
                  "handle": [{ "handler": "reverse_proxy", "upstreams": [{ "dial": "10.0.0.40:80" }] }] }
            ]),
        );
        let e = create_route(
            &mut cfg,
            "srv0",
            "lan.scottkey.me",
            &["10.0.0.40:80".into()],
            &ProxyOptions::default(),
            false,
        )
        .unwrap();
        assert!(
            e.warnings.iter().all(|w| !w.contains("inner matchers")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn create_refuses_a_different_upstream_unless_replace() {
        let mut cfg = sample();
        let ups = ["10.0.0.9:80".to_string()];
        let opts = ProxyOptions::default();
        let e = create_route(&mut cfg, "srv0", "a.example.com", &ups, &opts, false)
            .unwrap_err()
            .to_string();
        assert!(e.contains("replace"), "{e}");
        assert_eq!(cfg, sample());
        let streaming = ProxyOptions {
            streaming: true,
            max_body_bytes: None,
            balancing: None,
        };
        assert!(create_route(
            &mut cfg,
            "srv0",
            "a.example.com",
            &["10.0.0.5:8080".into()],
            &streaming,
            false
        )
        .is_err());
        let e = create_route(&mut cfg, "srv0", "a.example.com", &ups, &opts, true).unwrap();
        assert_eq!(e.action, RouteAction::Updated);
        assert_eq!(routes(&cfg)[0], build_route("a.example.com", &ups, &opts));
        assert!(create_route(
            &mut caddyfile_style(),
            "srv0",
            "a.scottkey.me",
            &ups,
            &opts,
            true
        )
        .is_err());
    }

    fn subroute_site(host: &str, inner: Value) -> Value {
        json!({
            "apps": { "http": { "servers": {
                "srv0": { "listen": [":443"], "routes": [
                    {
                        "match": [{ "host": [host] }],
                        "handle": [{ "handler": "subroute", "routes": inner }],
                        "terminal": true
                    }
                ]}
            }}}
        })
    }

    fn replace(cfg: &mut Value, host: &str) -> Result<RouteEdit> {
        create_route(
            cfg,
            "srv0",
            host,
            &["10.0.0.99:80".into()],
            &ProxyOptions::default(),
            true,
        )
    }

    #[test]
    fn replace_refuses_routes_build_route_cannot_express() {
        let guarded = subroute_site(
            "admin.scottkey.me",
            json!([
                { "match": [{ "not": [{ "remote_ip": { "ranges": ["10.0.0.0/8"] } }] }],
                  "handle": [{ "handler": "static_response", "status_code": 403 }] },
                { "handle": [
                    { "handler": "headers", "response": { "set": { "X-Frame-Options": ["DENY"] } } },
                    { "handler": "encode", "encodings": { "gzip": {} } },
                    { "handler": "reverse_proxy", "upstreams": [{ "dial": "10.0.0.40:80" }] }
                ] }
            ]),
        );
        let split = subroute_site(
            "app.scottkey.me",
            json!([
                { "group": "group2",
                  "match": [{ "path": ["/api/*"] }],
                  "handle": [{ "handler": "reverse_proxy", "upstreams": [{ "dial": "10.0.0.41:9000" }] }] },
                { "group": "group2",
                  "handle": [{ "handler": "reverse_proxy", "upstreams": [{ "dial": "10.0.0.41:3000" }] }] }
            ]),
        );
        let wildcard = subroute_site(
            "*.scottkey.me",
            json!([
                { "match": [{ "host": ["jelly.scottkey.me"] }],
                  "handle": [{ "handler": "subroute", "routes": [
                      { "handle": [{ "handler": "reverse_proxy",
                                     "upstreams": [{ "dial": "10.0.0.30:8096" }] }] }
                  ] }],
                  "terminal": true },
                { "handle": [{ "handler": "static_response", "abort": true }] }
            ]),
        );
        for (mut cfg, host) in [
            (guarded, "admin.scottkey.me"),
            (split, "app.scottkey.me"),
            (wildcard, "*.scottkey.me"),
        ] {
            let before = cfg.clone();
            let e = replace(&mut cfg, host).unwrap_err().to_string();
            assert_eq!(
                e,
                format!("route for {host} has extra handlers/matchers; edit it by hand")
            );
            assert_eq!(cfg, before);
        }
    }

    #[test]
    fn replace_refuses_extra_handlers_around_a_single_proxy() {
        let mut cfg = subroute_site(
            "admin.scottkey.me",
            json!([
                { "match": [{ "remote_ip": { "ranges": ["10.0.0.0/8"] } }],
                  "handle": [{ "handler": "reverse_proxy", "upstreams": [{ "dial": "10.0.0.40:80" }] }] }
            ]),
        );
        let e = replace(&mut cfg, "admin.scottkey.me")
            .unwrap_err()
            .to_string();
        assert_eq!(
            e,
            "route for admin.scottkey.me has extra handlers/matchers; edit it by hand"
        );
        let mut cfg = subroute_site(
            "auth.scottkey.me",
            json!([
                { "handle": [
                    { "handler": "reverse_proxy", "upstreams": [{ "dial": "10.0.0.50:9091" }],
                      "handle_response": [{ "match": { "status_code": [2] } }] },
                    { "handler": "headers", "request": { "set": { "X-Auth": ["1"] } } }
                ] }
            ]),
        );
        assert!(replace(&mut cfg, "auth.scottkey.me").is_err());
    }

    #[test]
    fn replace_rewrites_a_plain_single_proxy_subroute() {
        let mut cfg = caddyfile_style();
        let e = replace(&mut cfg, "gitea.scottkey.me").unwrap();
        assert_eq!(e.action, RouteAction::Updated);
        assert_eq!(
            routes(&cfg)[0],
            build_route(
                "gitea.scottkey.me",
                &["10.0.0.99:80".into()],
                &ProxyOptions::default()
            )
        );
    }

    #[test]
    fn create_against_adapted_caddyfile_appends_and_keeps_existing_routes() {
        let before = adapted();
        let mut cfg = adapted();
        let e = create_route(
            &mut cfg,
            "srv0",
            "new.scottkey.me",
            &["10.0.0.50:8000".into()],
            &ProxyOptions::default(),
            false,
        )
        .unwrap();
        assert_eq!(e.action, RouteAction::Inserted);
        assert_eq!(e.index, 5);
        let after = routes(&cfg);
        assert_eq!(after.len(), 6);
        assert_eq!(&after[..5], &routes(&before)[..]);
        assert_eq!(route_hosts(&after[5]), vec!["new.scottkey.me"]);
        assert_eq!(cfg["apps"]["tls"], before["apps"]["tls"]);
    }

    #[test]
    fn create_against_adapted_caddyfile_never_rewrites_an_existing_site() {
        let opts = ProxyOptions::default();
        for (host, up) in [
            ("home.scottkey.me", "10.0.0.99:8123"),
            ("admin.scottkey.me", "10.0.0.99:9000"),
            ("app.scottkey.me", "10.0.0.99:3000"),
            ("gitea.scottkey.me", "10.0.0.99:3000"),
            ("caddy.scottkey.me", "10.0.0.99:2019"),
        ] {
            let mut cfg = adapted();
            let r = create_route(&mut cfg, "srv0", host, &[up.into()], &opts, false);
            assert!(r.is_err(), "{host}: {r:?}");
            assert_eq!(cfg, adapted(), "{host}");
        }
    }
}
