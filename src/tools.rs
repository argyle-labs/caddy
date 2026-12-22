use plugin_toolkit::contract::paging::{Page, PageParams};
use plugin_toolkit::prelude::*;
use plugin_toolkit::secrets::{self, MissingSecret, Secret};
use plugin_toolkit::serde_json::Value;

use crate::api::{check_dial, check_segment, is_conflict, normalize_host, Caddy};
use crate::redact::{redact_config, redact_value, Redacted};
use crate::routes::{self, ProxyRoute, RouteAction};
use crate::tls::{self, host_matches, Change, TlsReport};
use crate::{endpoint_db, EndpointEntry};

pub const PROVIDER: &str = "caddy";
pub const MAX_ATTEMPTS: usize = 3;
const DEFAULT_ADMIN: &str = "localhost:2019";

pub fn api_key(name: &str) -> Result<Option<Secret<String>>> {
    match secrets::resolve_scoped(PROVIDER, name, "api_key") {
        Ok(key) => Ok(Some(key)),
        Err(e) if e.downcast_ref::<MissingSecret>().is_some() => Ok(None),
        Err(e) => Err(e),
    }
}

pub async fn connect(name: &str) -> Result<Caddy> {
    let key = api_key(name)?;
    let row = endpoint_db::require(name)?;
    require_routes(name, &row.routes)?;
    let base_url = route::resolve_reachable(name, &row.routes, false).await?;
    Caddy::new(&base_url, key.as_ref().map(|k| k.expose_secret().as_str()))
}

pub fn require_routes<T>(name: &str, routes: &[T]) -> Result<()> {
    if routes.is_empty() {
        bail!("endpoint {name} has no routes; set routes to the Caddy admin API (port 2019)");
    }
    Ok(())
}

fn entry(row: crate::EndpointRow) -> EndpointEntry {
    EndpointEntry {
        name: row.name,
        routes: row.routes,
        enabled: row.enabled,
        persist_ready: row.persist_ready,
        host_confirmed: row.host_confirmed,
    }
}

pub const NOT_ADOPTED: &str = "this Caddy is not adopted: a restart or `caddy reload` of its \
     Caddyfile discards admin-API changes; run caddy.adopt and apply its required_host_change";

pub const HOST_RELOADS_CADDYFILE: &str = "persistence ready but host still reloads from Caddyfile \
     — API routes will be lost on reload; apply required_host_change, then run \
     caddy.adopt --confirm-host";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Adoption {
    NotAdopted,
    PersistReady,
    HostConfirmed,
}

impl Adoption {
    pub fn of(row: &crate::EndpointRow) -> Self {
        if row.host_confirmed == Some(true) {
            Adoption::HostConfirmed
        } else if row.persist_ready == Some(true) {
            Adoption::PersistReady
        } else {
            Adoption::NotAdopted
        }
    }

    /// Live `admin.config.persist == false` overrides whatever is stored.
    pub fn effective(self, config: &Value) -> Self {
        if config.pointer("/admin/config/persist") == Some(&Value::Bool(false)) {
            Adoption::NotAdopted
        } else {
            self
        }
    }

    pub fn warnings(self) -> Vec<String> {
        match self {
            Adoption::NotAdopted => vec![NOT_ADOPTED.to_string()],
            Adoption::PersistReady => vec![HOST_RELOADS_CADDYFILE.to_string()],
            Adoption::HostConfirmed => vec![],
        }
    }
}

fn adoption(name: &str) -> Result<Adoption> {
    Ok(Adoption::of(&endpoint_db::require(name)?))
}

/// A stored adoption the live config contradicts (`persist` turned off since)
/// is cleared so the warning keeps firing until caddy.adopt runs again.
fn reconcile_adoption(
    name: &str,
    stored: Adoption,
    effective: Adoption,
    dry_run: bool,
    warnings: &mut Vec<String>,
) {
    let res = apply_reconcile(name, stored, effective, dry_run);
    warnings.extend(reconcile_warning(res));
}

/// The write has already committed, so a failure here must not fail the call.
fn reconcile_warning(res: Result<()>) -> Option<String> {
    res.err()
        .map(|e| format!("config written; failed to update stored adoption state: {e}"))
}

fn apply_reconcile(name: &str, stored: Adoption, effective: Adoption, dry_run: bool) -> Result<()> {
    if clears_adoption(stored, effective, dry_run) {
        let mut row = endpoint_db::require(name)?;
        if clear_stale_adoption(&mut row, stored) {
            endpoint_db::update(&row)?;
        }
    }
    Ok(())
}

fn clears_adoption(stored: Adoption, effective: Adoption, dry_run: bool) -> bool {
    !dry_run && stored != Adoption::NotAdopted && effective == Adoption::NotAdopted
}

/// Clears adoption only if the stored row still holds the `adopted` state read
/// before the write; a caddy.adopt that landed in between keeps its newer state.
/// Returns whether `row` changed and needs saving.
pub fn clear_stale_adoption(row: &mut crate::EndpointRow, adopted: Adoption) -> bool {
    if Adoption::of(row) != adopted || adopted == Adoption::NotAdopted {
        return false;
    }
    row.persist_ready = None;
    row.host_confirmed = None;
    true
}

#[orca_struct(args)]
pub struct ListArgs {
    #[orca(description = "Max endpoints to return this page (clamped to [1, 200]; default 50).")]
    #[arg(long)]
    pub limit: Option<u32>,
    #[orca(
        description = "Opaque cursor from a previous page's `nextCursor`. Omit for the first page."
    )]
    #[arg(long)]
    pub cursor: Option<String>,
}

#[orca_struct]
pub struct ListOutput {
    pub endpoints: Vec<EndpointEntry>,
    pub next_cursor: Option<String>,
    pub total: Option<u64>,
}

#[orca_tool(
    id = "01a267f6-bb1e-7ed1-9e8d-2ccb8d378cd0",
    domain = "caddy",
    verb = "list",
    role = "read",
    description = "Registered caddy endpoints."
)]
async fn caddy_list(args: ListArgs, _ctx: &ToolCtx) -> Result<ListOutput> {
    let mut endpoints: Vec<EndpointEntry> = endpoint_db::list()?.into_iter().map(entry).collect();
    endpoints.sort_by(|a, b| a.name.cmp(&b.name));
    let page = Page::from_slice(
        endpoints,
        &PageParams {
            limit: args.limit,
            cursor: args.cursor,
        },
    );
    Ok(ListOutput {
        endpoints: page.items,
        next_cursor: page.next_cursor,
        total: page.total,
    })
}

#[orca_struct(args)]
pub struct EndpointArgs {
    #[orca(description = "Registered caddy endpoint name.")]
    #[arg(long)]
    pub name: String,
}

#[orca_struct]
pub struct DetailOutput {
    pub endpoint: EndpointEntry,
}

#[orca_tool(
    id = "01a267f6-bb1e-7226-86da-4fbffce18ee4",
    domain = "caddy",
    verb = "detail",
    role = "read",
    description = "One registered caddy endpoint."
)]
async fn caddy_detail(args: EndpointArgs, _ctx: &ToolCtx) -> Result<DetailOutput> {
    Ok(DetailOutput {
        endpoint: entry(endpoint_db::require(&args.name)?),
    })
}

#[orca_struct(args)]
#[orca(deny_unknown)]
pub struct CreateArgs {
    #[arg(long)]
    pub name: String,
    #[arg(long)]
    pub api_key: String,
    #[orca(
        description = "Reachable path(s), tried in order. Repeatable: `--route kind=url` or a JSON object. e.g. `--route lan=http://10.0.0.5:2019`."
    )]
    #[arg(long = "route", value_parser = route::parse_route, action = clap::ArgAction::Append)]
    #[orca(default)]
    pub routes: Vec<route::Route>,
}

#[orca_tool(
    id = "01a267f6-bb1e-79ff-b54b-827c1a493e50",
    domain = "caddy",
    verb = "create",
    description = "Register a caddy endpoint. Adoption (`persist_ready`, `host_confirmed`) is not settable here; only caddy.adopt records it."
)]
async fn caddy_create(args: CreateArgs, _ctx: &ToolCtx) -> Result<DetailOutput> {
    runtime::validate_endpoint_name(&args.name)?;
    let row = crate::EndpointRow {
        name: args.name,
        api_key: args.api_key,
        persist_ready: None,
        host_confirmed: None,
        routes: route::Routes::from(args.routes),
        enabled: true,
    };
    endpoint_db::insert(&row).map_err(|e| runtime::map_insert_conflict(e, PROVIDER, &row.name))?;
    if let Err(e) = endpoint_db::store_secrets(&row) {
        endpoint_db::remove(&row.name).ok();
        return Err(e);
    }
    Ok(DetailOutput {
        endpoint: entry(row),
    })
}

#[orca_struct(args)]
#[orca(deny_unknown)]
pub struct UpdateArgs {
    #[arg(long)]
    pub name: String,
    #[arg(long)]
    pub api_key: Option<String>,
    #[orca(
        description = "Replace the reachable-path set. Repeatable: `--route kind=url` or a JSON object. Omit to leave routes unchanged."
    )]
    #[arg(long = "route", value_parser = route::parse_route, action = clap::ArgAction::Append)]
    #[orca(default)]
    pub routes: Vec<route::Route>,
    #[arg(long)]
    pub enabled: Option<bool>,
}

#[orca_struct]
pub struct UpdateOutput {
    pub endpoint: EndpointEntry,
    pub applied: Vec<String>,
}

#[orca_tool(
    id = "01a267f6-bb1e-789a-93f4-ec8cb6f471e7",
    domain = "caddy",
    verb = "update",
    description = "Patch a caddy endpoint. Adoption (`persist_ready`, `host_confirmed`) is not settable here; only caddy.adopt records it."
)]
async fn caddy_update(args: UpdateArgs, _ctx: &ToolCtx) -> Result<UpdateOutput> {
    runtime::validate_endpoint_name(&args.name)?;
    let mut row = endpoint_db::get(&args.name)?
        .ok_or_else(|| runtime::missing_row_error(PROVIDER, &args.name))?;
    let mut applied = Vec::new();
    if let Some(v) = args.api_key {
        row.api_key = v;
        applied.push("api_key".to_string());
    }
    if !args.routes.is_empty() {
        row.routes = route::Routes::from(args.routes);
        applied.push("routes".to_string());
    }
    if let Some(v) = args.enabled {
        row.enabled = v;
        applied.push("enabled".to_string());
    }
    if applied.is_empty() {
        bail!("no fields to update; pass at least one flag");
    }
    if !endpoint_db::update(&row)? {
        bail!("update reported no row change for `{}`", row.name);
    }
    endpoint_db::store_secrets(&row)?;
    Ok(UpdateOutput {
        endpoint: entry(row),
        applied,
    })
}

pub fn config_warnings(config: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if config
        .pointer("/admin/config/load")
        .is_some_and(|v| !v.is_null())
    {
        out.push(
            "admin.config.load is set: Caddy pulls its config from a loader, which can replace \
             changes made through the admin API"
                .to_string(),
        );
    }
    out
}

#[orca_struct]
#[derive(Debug, Clone)]
pub struct Status {
    pub servers: Vec<String>,
    pub routes: usize,
    pub upstreams: Option<usize>,
    pub upstreams_error: Option<String>,
    pub warnings: Vec<String>,
}

pub async fn status(c: &Caddy, config: &Value) -> Status {
    let (upstreams, upstreams_error) = match c.upstream_count().await {
        Ok(n) => (Some(n), None),
        Err(e) => (None, Some(format!("{e:#}"))),
    };
    Status {
        servers: routes::server_names(config),
        routes: routes::list_routes(config).len(),
        upstreams,
        upstreams_error,
        warnings: config_warnings(config),
    }
}

#[orca_tool(
    id = "01a267f6-bb1e-7a8c-8c20-e543e6b9b9b8",
    domain = "caddy",
    verb = "status",
    role = "read",
    description = "Http servers, reverse-proxy route count and live upstream count (`GET /config/`, `GET /reverse_proxy/upstreams`)."
)]
async fn caddy_status(args: EndpointArgs, _ctx: &ToolCtx) -> Result<Status> {
    let c = connect(&args.name).await?;
    let snap = c.config().await?;
    Ok(status(&c, &snap.config).await)
}

#[orca_tool(
    id = "01a267f6-bb1e-7335-b645-fba31b5332fd",
    domain = "caddy",
    verb = "config.get",
    role = "read",
    description = "The current config with secret-shaped keys and DNS provider / EAB settings redacted (`GET /config/`)."
)]
async fn caddy_config_get(args: EndpointArgs, _ctx: &ToolCtx) -> Result<JsonAny> {
    let snap = connect(&args.name).await?.config().await?;
    Ok(JsonAny(redact_value(snap.config)))
}

#[orca_tool(
    id = "01a267f6-bb1e-79e4-8e7c-1eaf8ce06f14",
    description = "The current config for review, redacted like `caddy.config.get`, with the JSON pointer of every redacted value (`GET /config/`). It is not a restorable copy: back up Caddy's `autosave.json` through `service.backup` for that.",
    domain = "caddy",
    verb = "config.export",
    role = "read",
    execute_gated = false
)]
async fn caddy_config_export(args: EndpointArgs, _ctx: &ToolCtx) -> Result<Redacted> {
    let snap = connect(&args.name).await?.config().await?;
    Ok(redact_config(snap.config))
}

#[derive(Debug, Clone)]
pub struct Planned<T> {
    pub out: T,
    pub changes: Vec<Change>,
}

pub async fn commit<T>(
    c: &Caddy,
    dry_run: bool,
    mut plan: impl FnMut(&mut Value) -> Result<Planned<T>>,
) -> Result<Planned<T>> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let snap = c.config().await?;
        let mut cfg = snap.config.clone();
        let planned = plan(&mut cfg)?;
        if dry_run || cfg == snap.config {
            return Ok(planned);
        }
        let etag = require_etag(&snap)?;
        let empty = plugin_toolkit::serde_json::Map::new();
        let before = snap.config.as_object().unwrap_or(&empty);
        let after = cfg.as_object().unwrap_or(&empty);
        let touched: Vec<&String> = before
            .keys()
            .chain(after.keys())
            .filter(|k| before.get(*k) != after.get(*k))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let [key] = touched.as_slice() else {
            bail!("refusing a write that spans several top-level keys: {touched:?}");
        };
        check_segment("config key", key)?;
        let Some(value) = after.get(*key) else {
            bail!("refusing to remove top-level config key {key}");
        };
        let res = if before.contains_key(*key) {
            c.patch(key, value, Some(etag)).await
        } else {
            c.put(key, value, Some(etag)).await
        };
        match res {
            Ok(()) => return Ok(planned),
            Err(e) if is_conflict(&e) && attempt < MAX_ATTEMPTS => continue,
            Err(e) => return Err(e),
        }
    }
}

pub fn require_etag(snap: &crate::api::Snapshot) -> Result<&str> {
    snap.etag.as_deref().ok_or_else(|| {
        anyhow!(
            "GET /config/ returned no Etag; refusing to write without If-Match, since a \
             concurrent change could be silently overwritten"
        )
    })
}

fn admin_listen(config: &Value) -> String {
    let raw = config
        .pointer("/admin/listen")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_ADMIN);
    raw.strip_prefix("tcp/").unwrap_or(raw).to_string()
}

fn split_addr(addr: &str) -> Option<(String, String)> {
    let (host, port) = addr.rsplit_once(':')?;
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let ip = host.parse::<std::net::IpAddr>().ok().map(|ip| match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4),
        v4 => v4,
    });
    let host = match ip {
        _ if host.is_empty() => "*".to_string(),
        Some(ip) if ip.is_unspecified() => "*".to_string(),
        Some(ip) if ip.is_loopback() => "loopback".to_string(),
        Some(ip) => ip.to_string(),
        None if host == "localhost" => "loopback".to_string(),
        None => host,
    };
    Some((host, port.to_string()))
}

pub fn same_addr(dial: &str, listen: &str) -> bool {
    if dial.starts_with("unix/") || listen.starts_with("unix/") {
        return dial.trim_start_matches("unix/").trim_start_matches('/')
            == listen.trim_start_matches("unix/").trim_start_matches('/');
    }
    match (split_addr(dial), split_addr(listen)) {
        (Some((dh, dp)), Some((lh, lp))) => dp == lp && (lh == "*" || dh == lh),
        _ => false,
    }
}

fn base_authority(base_url: &str) -> (String, Option<String>) {
    let rest = base_url.split_once("://").map_or(base_url, |(_, r)| r);
    let authority = rest.split('/').next().unwrap_or(rest);
    let host = match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h,
        _ => authority,
    };
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let with_port = authority.contains(':').then(|| authority.to_string());
    (host, with_port)
}

pub fn guard_self(config: &Value, base_url: &str, host: &str, upstreams: &[String]) -> Result<()> {
    let listen = admin_listen(config);
    let (base_host, base_addr) = base_authority(base_url);
    for u in upstreams {
        if same_addr(u, &listen) || base_addr.as_deref().is_some_and(|a| same_addr(u, a)) {
            bail!("refusing to route to {u}: it is this Caddy's admin API");
        }
    }
    if base_host.parse::<std::net::IpAddr>().is_err() && host_matches(host, &base_host) {
        bail!("refusing to change the route for {host}: orca reaches this Caddy's admin API through it");
    }
    Ok(())
}

#[orca_struct(args)]
pub struct RouteSetArgs {
    #[orca(description = "Registered caddy endpoint name.")]
    #[arg(long)]
    pub name: String,
    #[orca(
        description = "Hostname to route, e.g. `service.example.com`. ASCII only (punycode for internationalized names); `*.example.com` matches exactly one label."
    )]
    #[arg(long)]
    pub host: String,
    #[orca(
        description = "Upstream dial addresses in preferred order: `host:port`, `[ipv6]:port` or `unix//path`. Comma-separated on the CLI."
    )]
    #[arg(long, value_delimiter = ',', required = true)]
    #[serde(deserialize_with = "comma_separated")]
    pub upstream: Vec<String>,
    #[orca(description = "Http server to edit; optional when the instance has exactly one.")]
    #[arg(long)]
    pub server: Option<String>,
    #[orca(
        description = "Overwrite hand-tuned balancing on the existing route with the passed balancing options."
    )]
    #[arg(long)]
    #[serde(default)]
    pub replace: bool,
    #[command(flatten)]
    #[serde(flatten)]
    pub balancing: BalancingArgs,
}

#[orca_struct(args)]
pub struct BalancingArgs {
    #[orca(
        description = "How Caddy picks among several upstreams. `first` (the default with more than one upstream) sends traffic to the first healthy upstream in the listed order and fails over down the list."
    )]
    #[arg(long, value_parser = routes::LbPolicy::parse)]
    pub lb_policy: Option<routes::LbPolicy>,
    #[orca(
        description = "Path Caddy polls on each upstream to check health, e.g. `/api/health`. Omit to rely on passive health only."
    )]
    #[arg(long)]
    pub health_uri: Option<String>,
    #[orca(description = "Time between active health checks. Default `10s`.")]
    #[arg(long)]
    pub health_interval: Option<String>,
    #[orca(description = "Time an active health check may take. Default `3s`.")]
    #[arg(long)]
    pub health_timeout: Option<String>,
    #[orca(
        description = "How long a failed upstream is skipped after a proxied request to it fails. Default `30s`."
    )]
    #[arg(long)]
    pub fail_duration: Option<String>,
    #[orca(
        description = "How long a request keeps retrying the next upstream before failing. Default `5s`."
    )]
    #[arg(long)]
    pub try_duration: Option<String>,
}

impl BalancingArgs {
    fn is_empty(&self) -> bool {
        self.lb_policy.is_none()
            && self.health_uri.is_none()
            && self.health_interval.is_none()
            && self.health_timeout.is_none()
            && self.fail_duration.is_none()
            && self.try_duration.is_none()
    }

    /// Balancing for `upstream_count` upstreams; none for a lone upstream with no options.
    pub fn resolve(&self, upstream_count: usize) -> Result<Option<routes::Balancing>> {
        if upstream_count < 2 && self.is_empty() {
            return Ok(None);
        }
        if self.health_uri.is_none()
            && (self.health_interval.is_some() || self.health_timeout.is_some())
        {
            bail!("health_interval and health_timeout need health_uri");
        }
        let active_health = match self.health_uri.as_deref().map(str::trim) {
            None => None,
            Some(uri) if !uri.starts_with('/') => {
                bail!("health_uri must be a path starting with '/', got {uri:?}")
            }
            Some(uri) => Some(routes::ActiveHealth {
                uri: uri.to_string(),
                interval: duration_or("health_interval", &self.health_interval, "10s")?,
                timeout: duration_or("health_timeout", &self.health_timeout, "3s")?,
            }),
        };
        let try_duration = duration_or("try_duration", &self.try_duration, "5s")?;
        if upstream_count > 1 && is_zero_duration(&try_duration) {
            bail!("try_duration must be above zero with several upstreams; 0s stops retrying the next upstream");
        }
        let fail_duration = duration_or("fail_duration", &self.fail_duration, "30s")?;
        if is_zero_duration(&fail_duration) {
            bail!(
                "fail_duration must be above zero; 0s turns off passive health checks and failover"
            );
        }
        Ok(Some(routes::Balancing {
            policy: self.lb_policy.unwrap_or_default(),
            try_duration,
            fail_duration,
            active_health,
        }))
    }
}

fn duration_or(field: &str, given: &Option<String>, default: &str) -> Result<String> {
    let Some(given) = given else {
        return Ok(default.to_string());
    };
    let given = given.trim();
    if !is_caddy_duration(given) {
        bail!("{field} must be a duration like 500ms, 10s, 1m30s or 1d, got {given:?}");
    }
    Ok(given.to_string())
}

fn is_zero_duration(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_digit() && c != '.')
        .filter(|number| !number.is_empty())
        .all(|number| number.parse::<f64>() == Ok(0.0))
}

fn is_caddy_duration(text: &str) -> bool {
    const UNITS: [&str; 8] = ["ns", "us", "µs", "ms", "s", "m", "h", "d"];
    let mut rest = text;
    while !rest.is_empty() {
        let number_len = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(rest.len());
        if number_len == 0 || rest[..number_len].parse::<f64>().is_err() {
            return false;
        }
        rest = &rest[number_len..];
        let Some(unit) = UNITS
            .iter()
            .filter(|u| rest.starts_with(*u))
            .max_by_key(|u| u.len())
        else {
            return false;
        };
        rest = &rest[unit.len()..];
    }
    !text.is_empty()
}

/// Trims each upstream and rejects empty, comma-carrying or repeated entries, keeping order.
pub fn normalize_upstreams<S: AsRef<str>>(entries: &[S]) -> Result<Vec<String>> {
    let mut upstreams: Vec<String> = Vec::with_capacity(entries.len());
    for entry in entries {
        let raw = entry.as_ref();
        let upstream = raw.trim();
        if upstream.is_empty() {
            bail!("upstream list has an empty entry ({raw:?}); remove the stray comma or blank");
        }
        if upstream.contains(',') {
            bail!("upstream {upstream:?} contains a comma; pass a list of addresses or one comma-separated string, not both");
        }
        if upstreams.iter().any(|seen| seen == upstream) {
            bail!("upstream {upstream:?} is listed more than once");
        }
        upstreams.push(upstream.to_owned());
    }
    if upstreams.is_empty() {
        bail!("pass at least one upstream");
    }
    Ok(upstreams)
}

/// Accepts a list taken literally, or one comma-separated string as the CLI's `upstream=a,b` sends.
fn comma_separated<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: plugin_toolkit::serde::Deserializer<'de>,
{
    use plugin_toolkit::serde::de::{Error, SeqAccess, Visitor};

    struct UpstreamListVisitor;

    impl<'de> Visitor<'de> for UpstreamListVisitor {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a list of upstream addresses or one comma-separated string")
        }

        fn visit_str<E: Error>(self, text: &str) -> std::result::Result<Self::Value, E> {
            let entries: Vec<&str> = text.split(',').collect();
            normalize_upstreams(&entries).map_err(E::custom)
        }

        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut entries: Vec<String> = Vec::new();
            while let Some(entry) = seq.next_element::<String>()? {
                entries.push(entry);
            }
            normalize_upstreams(&entries).map_err(A::Error::custom)
        }
    }

    deserializer.deserialize_any(UpstreamListVisitor)
}

#[orca_struct]
#[derive(Debug, Clone)]
pub struct RouteSetReport {
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    pub route: ProxyRoute,
    pub action: RouteAction,
    pub index: usize,
    pub changed: bool,
    pub tls: TlsReport,
    pub changes: Vec<Change>,
    pub warnings: Vec<String>,
}

pub async fn set_route(
    c: &Caddy,
    args: &RouteSetArgs,
    dry_run: bool,
    adopted: Adoption,
) -> Result<(RouteSetReport, Adoption)> {
    let host = normalize_host(&args.host)?;
    let upstreams = normalize_upstreams(&args.upstream)?;
    for u in &upstreams {
        check_dial(u)?;
    }
    let balancing = args.balancing.resolve(upstreams.len())?;
    let base_url = c.base_url().to_string();
    let planned = commit(c, dry_run, |cfg| {
        let server = routes::choose_server(cfg, args.server.as_deref())?;
        check_segment("server", &server)?;
        let existing = routes::host_route(cfg, &server, &host)?
            .and_then(|(_, r)| routes::route_upstreams(r))
            .unwrap_or_default();
        guard_self(
            cfg,
            &base_url,
            &host,
            &[upstreams.clone(), existing].concat(),
        )?;
        let request = match &balancing {
            Some(balancing) if !args.balancing.is_empty() => routes::BalancingRequest::Chosen {
                balancing,
                replace: args.replace,
            },
            defaults => routes::BalancingRequest::Defaults(defaults.as_ref()),
        };
        let edit = routes::upsert_route(cfg, &server, &host, &upstreams, request)?;
        let (tls, tls_changes) = tls::apply(cfg, &host, false);
        let mut changes = tls_changes;
        changes.extend(edit.changes);
        let effective = adopted.effective(cfg);
        let mut warnings = config_warnings(cfg);
        warnings.extend(effective.warnings());
        warnings.extend(tls.warnings.iter().cloned());
        warnings.extend(edit.warnings);
        Ok(Planned {
            out: (
                RouteSetReport {
                    dry_run,
                    route: ProxyRoute {
                        server,
                        hosts: vec![host.clone()],
                        upstreams: upstreams.clone(),
                        nested: false,
                    },
                    action: edit.action,
                    index: edit.index,
                    changed: !changes.is_empty(),
                    tls,
                    changes: changes.clone(),
                    warnings,
                },
                effective,
            ),
            changes,
        })
    })
    .await?;
    Ok(planned.out)
}

#[orca_tool(
    id = "01a267f6-bb1e-7966-af14-651b26e001cb",
    description = "Point a host at upstreams and make sure a TLS automation policy covers it, in one `If-Match` write of `/config/apps` computed from one snapshot. The route is planned first, so a refused route writes nothing. An uncovered host joins the subjects of the DNS-01 policy sharing at least two domain labels with it. An existing route that matches only by host has its single `reverse_proxy` upstreams replaced; otherwise a route is inserted ahead of any wildcard or catch-all route that would shadow it. `dryRun` returns the same report without writing.",
    domain = "caddy",
    verb = "route.set",
    role = "admin",
    execute_gated = false,
    dry_run_aware = true
)]
async fn caddy_route_set(args: RouteSetArgs, ctx: &ToolCtx) -> Result<RouteSetReport> {
    let c = connect(&args.name).await?;
    let adopted = adoption(&args.name)?;
    let (mut report, effective) = set_route(&c, &args, ctx.dry_run(), adopted).await?;
    reconcile_adoption(
        &args.name,
        adopted,
        effective,
        report.dry_run,
        &mut report.warnings,
    );
    Ok(report)
}

#[orca_struct(args)]
pub struct RouteCreateArgs {
    #[orca(description = "Registered caddy endpoint name.")]
    #[arg(long)]
    pub name: String,
    #[orca(
        description = "Hostname to route, e.g. `service.example.com`. ASCII only (punycode for internationalized names); `*.example.com` matches exactly one label."
    )]
    #[arg(long)]
    pub host: String,
    #[orca(
        description = "Upstream dial addresses in preferred order: `host:port`, `[ipv6]:port` or `unix//path`. Comma-separated on the CLI."
    )]
    #[arg(long, value_delimiter = ',', required = true)]
    #[serde(deserialize_with = "comma_separated")]
    pub upstream: Vec<String>,
    #[orca(
        description = "Http server to edit; defaults to the one listening on :443, else the sole server."
    )]
    #[arg(long)]
    pub server: Option<String>,
    #[orca(
        description = "Flush responses immediately (`flush_interval: -1`), for SSE and other streaming upstreams."
    )]
    #[arg(long)]
    #[serde(default)]
    pub streaming: bool,
    #[orca(
        description = "Cap request bodies at this many bytes. Caddy imposes no limit by default."
    )]
    #[arg(long)]
    pub max_body_bytes: Option<u64>,
    #[orca(
        description = "Overwrite an existing route for the host whose upstreams or options differ."
    )]
    #[arg(long)]
    #[serde(default)]
    pub replace: bool,
    #[command(flatten)]
    #[serde(flatten)]
    pub balancing: BalancingArgs,
}

pub async fn create_route(
    c: &Caddy,
    args: &RouteCreateArgs,
    dry_run: bool,
    adopted: Adoption,
) -> Result<(RouteSetReport, Adoption)> {
    let host = normalize_host(&args.host)?;
    let upstreams = normalize_upstreams(&args.upstream)?;
    for u in &upstreams {
        check_dial(u)?;
    }
    if args.max_body_bytes == Some(0) {
        bail!("max_body_bytes must be at least 1; Caddy treats 0 as no limit, so omit it instead");
    }
    let opts = routes::ProxyOptions {
        streaming: args.streaming,
        max_body_bytes: args.max_body_bytes,
        balancing: args.balancing.resolve(upstreams.len())?,
    };
    let base_url = c.base_url().to_string();
    let planned = commit(c, dry_run, |cfg| {
        let server = routes::https_server(cfg, args.server.as_deref())?;
        check_segment("server", &server)?;
        let existing = routes::host_route(cfg, &server, &host)?
            .and_then(|(_, r)| routes::route_upstreams(r))
            .unwrap_or_default();
        guard_self(
            cfg,
            &base_url,
            &host,
            &[upstreams.clone(), existing].concat(),
        )?;
        let edit = routes::create_route(cfg, &server, &host, &upstreams, &opts, args.replace)?;
        let (tls, tls_changes) = tls::apply(cfg, &host, false);
        let mut changes = tls_changes;
        changes.extend(edit.changes);
        let effective = adopted.effective(cfg);
        let mut warnings = config_warnings(cfg);
        warnings.extend(effective.warnings());
        warnings.extend(tls.warnings.iter().cloned());
        warnings.extend(edit.warnings);
        Ok(Planned {
            out: (
                RouteSetReport {
                    dry_run,
                    route: ProxyRoute {
                        server,
                        hosts: vec![host.clone()],
                        upstreams: upstreams.clone(),
                        nested: false,
                    },
                    action: edit.action,
                    index: edit.index,
                    changed: !changes.is_empty(),
                    tls,
                    changes: changes.clone(),
                    warnings,
                },
                effective,
            ),
            changes,
        })
    })
    .await?;
    Ok(planned.out)
}

#[orca_tool(
    id = "01a267f6-bb1e-7aee-b634-70e8f71c7acc",
    description = "Create a reverse-proxy route for a host on the http server listening on :443, relying on automatic HTTPS; an uncovered host joins the DNS-01 policy as in `caddy.route.set`. The same host, upstreams and options is a no-op; a host already routed differently is refused unless `replace`, which swaps in the new route whole. One `If-Match` write of `/config/apps`; `dryRun` returns the planned changes.",
    domain = "caddy",
    verb = "route.create",
    role = "admin",
    execute_gated = false,
    dry_run_aware = true
)]
async fn caddy_route_create(args: RouteCreateArgs, ctx: &ToolCtx) -> Result<RouteSetReport> {
    let c = connect(&args.name).await?;
    let adopted = adoption(&args.name)?;
    let (mut report, effective) = create_route(&c, &args, ctx.dry_run(), adopted).await?;
    reconcile_adoption(
        &args.name,
        adopted,
        effective,
        report.dry_run,
        &mut report.warnings,
    );
    Ok(report)
}

#[orca_struct(args)]
pub struct RouteDeleteArgs {
    #[orca(description = "Registered caddy endpoint name.")]
    #[arg(long)]
    pub name: String,
    #[orca(description = "Hostname whose reverse-proxy route to remove.")]
    #[arg(long)]
    pub host: String,
    #[orca(
        description = "Http server to edit; defaults to the one listening on :443, else the sole server."
    )]
    #[arg(long)]
    pub server: Option<String>,
    #[orca(description = "Succeed without changes when no route exists for the host.")]
    #[arg(long)]
    #[serde(default)]
    pub ignore_missing: bool,
}

#[orca_struct]
#[derive(Debug, Clone)]
pub struct RouteDeleteReport {
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    pub server: String,
    pub host: String,
    pub action: RouteAction,
    pub index: Option<usize>,
    pub changes: Vec<Change>,
    pub warnings: Vec<String>,
}

pub async fn delete_route(
    c: &Caddy,
    args: &RouteDeleteArgs,
    dry_run: bool,
    adopted: Adoption,
) -> Result<(RouteDeleteReport, Adoption)> {
    let host = normalize_host(&args.host)?;
    let base_url = c.base_url().to_string();
    let planned = commit(c, dry_run, |cfg| {
        let server = routes::https_server(cfg, args.server.as_deref())?;
        check_segment("server", &server)?;
        let Some(existing) = routes::host_route(cfg, &server, &host)?
            .map(|(_, r)| routes::route_upstreams(r).unwrap_or_default())
        else {
            if args.server.is_none() {
                let elsewhere: Vec<String> = routes::server_names(cfg)
                    .into_iter()
                    .filter(|s| *s != server)
                    .filter(|s| !matches!(routes::host_route(cfg, s, &host), Ok(None)))
                    .collect();
                if !elsewhere.is_empty() {
                    bail!(
                        "host '{host}' is not on server '{server}' but is routed on {}; pass \
                         --server",
                        elsewhere.join(", ")
                    );
                }
            }
            if !args.ignore_missing {
                bail!("no reverse-proxy route for host '{host}' on server '{server}'");
            }
            let effective = adopted.effective(cfg);
            return Ok(Planned {
                out: (
                    RouteDeleteReport {
                        dry_run,
                        server,
                        host: host.clone(),
                        action: RouteAction::Unchanged,
                        index: None,
                        changes: vec![],
                        warnings: [config_warnings(cfg), effective.warnings()].concat(),
                    },
                    effective,
                ),
                changes: vec![],
            });
        };
        guard_self(cfg, &base_url, &host, &existing)?;
        let edit = routes::delete_route(cfg, &server, &host)?;
        let effective = adopted.effective(cfg);
        Ok(Planned {
            out: (
                RouteDeleteReport {
                    dry_run,
                    server,
                    host: host.clone(),
                    action: edit.action,
                    index: Some(edit.index),
                    changes: edit.changes.clone(),
                    warnings: [config_warnings(cfg), effective.warnings()].concat(),
                },
                effective,
            ),
            changes: edit.changes,
        })
    })
    .await?;
    Ok(planned.out)
}

#[orca_tool(
    id = "01a267f6-bb1e-7476-9fe1-e2389639cbfe",
    description = "Remove the reverse-proxy route for a host, on the http server listening on :443 unless `server` is given; `ignore_missing` makes an absent host a no-op. A route shared with other hosts keeps serving them and only drops this host. Routes with non-host matchers, or hosts matched inside a subroute, are refused. One `If-Match` write of `/config/apps`; `dryRun` returns the report without writing.",
    domain = "caddy",
    verb = "route.delete",
    role = "admin",
    execute_gated = false,
    dry_run_aware = true
)]
async fn caddy_route_delete(args: RouteDeleteArgs, ctx: &ToolCtx) -> Result<RouteDeleteReport> {
    let c = connect(&args.name).await?;
    let adopted = adoption(&args.name)?;
    let (mut report, effective) = delete_route(&c, &args, ctx.dry_run(), adopted).await?;
    reconcile_adoption(
        &args.name,
        adopted,
        effective,
        report.dry_run,
        &mut report.warnings,
    );
    Ok(report)
}

#[orca_struct(args)]
pub struct TlsEnsureArgs {
    #[orca(description = "Registered caddy endpoint name.")]
    #[arg(long)]
    pub name: String,
    #[orca(description = "Hostname that needs a certificate.")]
    #[arg(long)]
    pub host: String,
}

#[orca_struct]
#[derive(Debug, Clone)]
pub struct TlsEnsureReport {
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    pub tls: TlsReport,
    pub changed: bool,
    pub changes: Vec<Change>,
    pub warnings: Vec<String>,
}

pub async fn ensure_tls(
    c: &Caddy,
    host: &str,
    dry_run: bool,
    adopted: Adoption,
) -> Result<(TlsEnsureReport, Adoption)> {
    let host = normalize_host(host)?;
    let planned = commit(c, dry_run, |cfg| {
        let (tls, changes) = tls::apply(cfg, &host, true);
        let effective = adopted.effective(cfg);
        let mut warnings = config_warnings(cfg);
        warnings.extend(effective.warnings());
        warnings.extend(tls.warnings.iter().cloned());
        Ok(Planned {
            out: (
                TlsEnsureReport {
                    dry_run,
                    changed: !changes.is_empty(),
                    tls,
                    changes: changes.clone(),
                    warnings,
                },
                effective,
            ),
            changes,
        })
    })
    .await?;
    Ok(planned.out)
}

#[orca_tool(
    id = "01a267f6-bb1e-74f2-83bf-a384d6fbbcd6",
    description = "Have Caddy obtain and renew a certificate for a host with no route. If no automation policy covers the host, it joins the subjects of the DNS-01 policy sharing at least two domain labels with it; then the host is added to `apps.tls.certificates.automate`. Reports the covering policy's challenge type and warns when it is not DNS-01. Without a qualifying policy nothing is written. One `If-Match` write of `/config/apps`; `dryRun` previews.",
    domain = "caddy",
    verb = "tls.ensure",
    role = "admin",
    execute_gated = false,
    dry_run_aware = true
)]
async fn caddy_tls_ensure(args: TlsEnsureArgs, ctx: &ToolCtx) -> Result<TlsEnsureReport> {
    let c = connect(&args.name).await?;
    let adopted = adoption(&args.name)?;
    let (mut report, effective) = ensure_tls(&c, &args.host, ctx.dry_run(), adopted).await?;
    reconcile_adoption(
        &args.name,
        adopted,
        effective,
        report.dry_run,
        &mut report.warnings,
    );
    Ok(report)
}

#[orca_struct]
#[derive(Debug, Clone)]
pub struct PersistReport {
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    pub changed: bool,
    pub changes: Vec<Change>,
    pub warnings: Vec<String>,
}

pub async fn persist(c: &Caddy, dry_run: bool) -> Result<PersistReport> {
    let planned = commit(c, dry_run, |cfg| {
        let mut changes = Vec::new();
        let path = "/admin/config/persist";
        if cfg.pointer(path) == Some(&Value::Bool(false)) {
            if let Some(v) = cfg.pointer_mut(path) {
                *v = Value::Bool(true);
            }
            changes.push(Change::new(
                path,
                Some(Value::Bool(false)),
                Some(Value::Bool(true)),
            ));
        }
        Ok(Planned {
            out: PersistReport {
                dry_run,
                changed: !changes.is_empty(),
                changes: changes.clone(),
                warnings: config_warnings(cfg),
            },
            changes,
        })
    })
    .await?;
    Ok(planned.out)
}

#[orca_tool(
    id = "01a267f6-bb1e-7266-9547-60303eada313",
    description = "Make sure Caddy autosaves admin-API changes to `autosave.json` (`admin.config.persist`, default true). Only an explicit `false` is rewritten, in one `If-Match` write of `/config/admin`. Caddy must run with `--resume` to start from the autosave. `dryRun` previews.",
    domain = "caddy",
    verb = "config.persist",
    role = "admin",
    execute_gated = false,
    dry_run_aware = true
)]
async fn caddy_config_persist(args: EndpointArgs, ctx: &ToolCtx) -> Result<PersistReport> {
    persist(&connect(&args.name).await?, ctx.dry_run()).await
}

#[orca_struct]
#[derive(Debug, Clone)]
pub struct ReloadReport {
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    pub reloaded: bool,
    pub status: Status,
}

async fn rewrite(c: &Caddy, dry_run: bool) -> Result<Value> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let snap = c.config().await?;
        if !dry_run {
            match c.replace(&snap.config, Some(require_etag(&snap)?)).await {
                Ok(()) => {}
                Err(e) if is_conflict(&e) && attempt < MAX_ATTEMPTS => continue,
                Err(e) => return Err(e),
            }
        }
        return Ok(snap.config);
    }
}

pub async fn reload(c: &Caddy, dry_run: bool) -> Result<ReloadReport> {
    let config = rewrite(c, dry_run).await?;
    Ok(ReloadReport {
        dry_run,
        reloaded: !dry_run,
        status: status(c, &config).await,
    })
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
pub enum AdoptAction {
    Unchanged,
    Adopted,
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq)]
pub struct UnitChange {
    pub unit: String,
    #[orca(
        description = "Drop-in override written for `unit`; the packaged unit file is left untouched so package upgrades that replace it neither clobber nor are blocked by the change."
    )]
    pub drop_in: String,
    pub exec_start: String,
    #[orca(
        description = "`None` removes `ExecReload`: reloading the Caddyfile would discard admin-API changes."
    )]
    pub exec_reload: Option<String>,
    pub autosave_path: String,
    #[orca(description = "Checks the unit seam must pass before applying the change.")]
    pub preconditions: Vec<String>,
    pub reason: String,
    pub rollback: UnitRollback,
}

#[orca_struct]
#[orca(description = "Undo `UnitChange`, then `systemctl daemon-reload` and restart `unit`.")]
#[derive(Debug, Clone, PartialEq)]
pub struct UnitRollback {
    pub remove: Vec<String>,
    #[orca(
        description = "Archived files to move back into place; empty because adoption archives nothing."
    )]
    pub restore: Vec<String>,
}

pub const ADOPT_DROP_IN: &str = "/etc/systemd/system/caddy.service.d/orca-adopt.conf";

pub fn required_host_change() -> UnitChange {
    UnitChange {
        unit: "caddy.service".to_string(),
        drop_in: ADOPT_DROP_IN.to_string(),
        exec_start: "/usr/bin/caddy run --resume --config /etc/caddy/Caddyfile --adapter caddyfile"
            .to_string(),
        exec_reload: None,
        autosave_path: AUTOSAVE.to_string(),
        preconditions: vec![
            format!("autosave file exists and is non-empty at {AUTOSAVE}"),
            "EnvironmentFile still provides CF_API_TOKEN".to_string(),
            format!("caddy validate --config {AUTOSAVE} passes"),
        ],
        reason: "start from the autosave so admin-API changes survive restarts and reloads; \
                 the Caddyfile is used only when the autosave is missing and may be stale \
                 relative to admin-API changes; an invalid autosave makes --resume fail to \
                 start, so it must validate first"
            .to_string(),
        rollback: UnitRollback {
            remove: vec![ADOPT_DROP_IN.to_string()],
            restore: Vec::new(),
        },
    }
}

#[orca_struct]
#[derive(Debug, Clone)]
pub struct AdoptReport {
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    pub action: AdoptAction,
    #[orca(
        description = "`admin.config.persist` in the `GET /config/` snapshot (unset means true)."
    )]
    pub persist_before: bool,
    #[orca(
        description = "`admin.config.persist` after this call: `persist_before` when `dryRun`, else true."
    )]
    pub persist_after: bool,
    pub autosave: String,
    pub changes: Vec<Change>,
    pub required_host_change: UnitChange,
    pub warnings: Vec<String>,
}

pub const AUTOSAVE: &str = "/var/lib/caddy/.config/caddy/autosave.json";

#[orca_struct(args)]
pub struct AdoptArgs {
    #[orca(description = "Registered caddy endpoint name.")]
    #[arg(long)]
    pub name: String,
    #[orca(
        description = "Record that the host unit now starts with `--resume` and no longer reloads the Caddyfile; route writes stop warning."
    )]
    #[arg(long)]
    #[serde(default)]
    pub confirm_host: bool,
}

pub const CONFIRM_HOST_ORDER: &str =
    "run caddy.adopt first, apply required_host_change, then caddy.adopt --confirm-host";

pub async fn adopt(
    c: &Caddy,
    persist_ready: bool,
    confirm_host: bool,
    dry_run: bool,
) -> Result<AdoptReport> {
    if confirm_host && !persist_ready {
        bail!("{CONFIRM_HOST_ORDER}");
    }
    let p = persist(c, dry_run || confirm_host).await?;
    // A persist flip in the same call would stamp host_confirmed over an
    // autosave the restarted unit never resumed from.
    if confirm_host && p.changed {
        bail!("{CONFIRM_HOST_ORDER}");
    }
    let mut warnings = p.warnings;
    if !confirm_host {
        warnings.push(HOST_RELOADS_CADDYFILE.to_string());
    }
    Ok(AdoptReport {
        dry_run,
        action: if p.changed || !persist_ready {
            AdoptAction::Adopted
        } else {
            AdoptAction::Unchanged
        },
        persist_before: !p.changed,
        persist_after: !dry_run || !p.changed,
        autosave: AUTOSAVE.to_string(),
        changes: p.changes,
        required_host_change: required_host_change(),
        warnings,
    })
}

#[orca_tool(
    id = "01a267f6-bb1e-7d2f-98e8-88cfc65fb872",
    description = "Make the admin API this Caddy's source of truth: turn `admin.config.persist` back on if it is `false` (`PATCH /config/admin`), then mark the endpoint persist-ready. With persist already on, no writes are made. The unit change that makes Caddy start from the autosave is returned as `required_host_change` for the host's service manager to apply; until a `--confirm-host` run records it applied, route writes warn that a host reload discards API routes. `dryRun` reads and plans without writing or recording anything.",
    domain = "caddy",
    verb = "adopt",
    role = "admin",
    execute_gated = false,
    dry_run_aware = true
)]
async fn caddy_adopt(args: AdoptArgs, ctx: &ToolCtx) -> Result<AdoptReport> {
    let c = connect(&args.name).await?;
    let persist_ready = endpoint_db::require(&args.name)?.persist_ready == Some(true);
    let report = adopt(&c, persist_ready, args.confirm_host, ctx.dry_run()).await?;
    save_adoption(&args.name, args.confirm_host, report.dry_run)?;
    Ok(report)
}

/// Re-reads the row so edits landing during the adopt round trip survive.
/// Skips the enabled check: the Caddy writes already landed, so a disable
/// mid-adopt must not drop the adoption record.
fn save_adoption(name: &str, confirm_host: bool, dry_run: bool) -> Result<()> {
    let mut row =
        endpoint_db::get(name)?.ok_or_else(|| runtime::missing_row_error(PROVIDER, name))?;
    if record_adoption(&mut row, confirm_host, dry_run) {
        endpoint_db::update(&row)?;
    }
    Ok(())
}

/// Returns whether `row` changed and needs saving.
pub fn record_adoption(row: &mut crate::EndpointRow, confirm_host: bool, dry_run: bool) -> bool {
    if dry_run {
        return false;
    }
    let before = (row.persist_ready, row.host_confirmed);
    row.persist_ready = Some(true);
    if confirm_host {
        row.host_confirmed = Some(true);
    }
    (row.persist_ready, row.host_confirmed) != before
}

#[orca_tool(
    id = "01a267f6-bb1e-70bb-88a8-697aa1db8f63",
    description = "Reload the running config unchanged: `GET /config/`, then `POST /config/` with the same body, `Cache-Control: must-revalidate` and `If-Match` (`POST /load` ignores `If-Match`), re-read on HTTP 412 up to three times. `dryRun` only reads.",
    domain = "caddy",
    verb = "reload",
    role = "admin",
    execute_gated = false,
    dry_run_aware = true
)]
async fn caddy_reload(args: EndpointArgs, ctx: &ToolCtx) -> Result<ReloadReport> {
    reload(&connect(&args.name).await?, ctx.dry_run()).await
}

#[orca_tool(
    id = "01a267f6-bb1e-7c9a-aae4-40d5e3e49461",
    domain = "caddy",
    verb = "route.list",
    role = "read",
    description = "Reverse-proxy routes (host → upstreams) across all http servers, including hosts matched inside subroutes (`nested`)."
)]
async fn caddy_route_list(args: EndpointArgs, _ctx: &ToolCtx) -> Result<Vec<ProxyRoute>> {
    let snap = connect(&args.name).await?.config().await?;
    Ok(routes::list_routes(&snap.config))
}

#[cfg(test)]
mod tests {
    #[test]
    fn reconcile_failure_becomes_warning() {
        assert_eq!(super::reconcile_warning(Ok(())), None);
        let w =
            super::reconcile_warning(Err(plugin_toolkit::anyhow::anyhow!("db locked"))).unwrap();
        assert_eq!(
            w,
            "config written; failed to update stored adoption state: db locked"
        );
    }

    use super::*;

    #[test]
    fn reconcile_clears_when_effective_not_adopted() {
        use Adoption::*;
        assert!(clears_adoption(PersistReady, NotAdopted, false));
        assert!(clears_adoption(HostConfirmed, NotAdopted, false));
        assert!(!clears_adoption(HostConfirmed, NotAdopted, true));
    }

    #[test]
    fn reconcile_unchanged_when_effective_matches() {
        use Adoption::*;
        for a in [NotAdopted, PersistReady, HostConfirmed] {
            assert!(!clears_adoption(a, a, false));
        }
    }

    const WRITES: [&str; 7] = [
        "caddy.adopt",
        "caddy.reload",
        "caddy.route.create",
        "caddy.route.set",
        "caddy.route.delete",
        "caddy.tls.ensure",
        "caddy.config.persist",
    ];

    #[test]
    fn create_route_rejects_zero_max_body_bytes() {
        let c = Caddy::new("http://127.0.0.1:1", None).unwrap();
        let args = RouteCreateArgs {
            name: "edge".into(),
            host: "svc.example.com".into(),
            upstream: vec!["127.0.0.1:8080".into()],
            server: None,
            streaming: false,
            max_body_bytes: Some(0),
            replace: false,
            balancing: BalancingArgs::default(),
        };
        let e = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(create_route(&c, &args, true, Adoption::HostConfirmed))
            .map(|(r, _)| r)
            .unwrap_err()
            .to_string();
        assert!(e.contains("max_body_bytes"), "{e}");
    }

    #[test]
    fn empty_routes_give_a_clear_error() {
        let e = require_routes::<String>("edge", &[])
            .unwrap_err()
            .to_string();
        assert!(e.contains("no routes"), "{e}");
        assert!(require_routes("edge", &["http://c.test".to_string()]).is_ok());
    }

    #[test]
    fn tools_declare_roles_and_dry_run() {
        let role = |n: &str| {
            plugin_toolkit::tool_registry::registered_tools()
                .iter()
                .find(|t| t.name() == n)
                .map(|t| t.required_role())
        };
        let aware = plugin_toolkit::tool_registry::registered_tools()
            .iter()
            .filter(|t| t.dry_run_aware())
            .map(|t| t.name())
            .collect::<Vec<_>>();
        for n in [
            "caddy.list",
            "caddy.detail",
            "caddy.status",
            "caddy.config.get",
            "caddy.config.export",
            "caddy.route.list",
        ] {
            assert_eq!(role(n), Some("read"), "{n}");
            assert!(!aware.contains(&n), "{n}");
        }
        for n in WRITES {
            assert_eq!(role(n), Some("admin"), "{n}");
            assert!(aware.contains(&n), "{n}");
        }
        for n in ["caddy.create", "caddy.update"] {
            assert_eq!(role(n), Some("admin"), "{n}");
            assert!(!aware.contains(&n), "{n}");
        }
        let gated = plugin_toolkit::tool_registry::registered_tools()
            .iter()
            .filter(|t| t.execute_gated())
            .map(|t| t.name())
            .collect::<Vec<_>>();
        assert!(WRITES.iter().all(|n| !gated.contains(n)));
    }

    #[test]
    fn hosts_are_normalized_and_validated() {
        assert_eq!(
            normalize_host("Orca.ScottKey.ME").unwrap(),
            "orca.scottkey.me"
        );
        assert!(normalize_host("*.example.com").is_ok());
        let long = format!("{}.com", "a".repeat(64));
        for bad in [
            "", "a b.com", "a/b", "a..b", "x.com/", "-a.com", "a-.com", "*", "a.*.com", &long,
        ] {
            assert!(normalize_host(bad).is_err(), "{bad}");
        }
        let e = normalize_host("bücher.example").unwrap_err().to_string();
        assert!(e.contains("punycode"), "{e}");
    }

    #[test]
    fn required_host_change_uses_absolute_binary_and_validates_autosave() {
        let c = required_host_change();
        assert_eq!(
            c.exec_start,
            "/usr/bin/caddy run --resume --config /etc/caddy/Caddyfile --adapter caddyfile"
        );
        assert!(c
            .preconditions
            .contains(&format!("caddy validate --config {AUTOSAVE} passes")));
    }

    #[test]
    fn dials_are_validated() {
        for ok in [
            "10.0.0.6:12000",
            "[::1]:80",
            "app.lan:8080",
            "unix//run/app.sock",
        ] {
            assert!(check_dial(ok).is_ok(), "{ok}");
        }
        for bad in [
            "10.0.0.6",
            "10.0.0.6:0",
            "a b:80",
            ":80",
            "h:99999",
            "{http.request.host}:80",
            "[::zz]:80",
            "http://x:80",
            "unix//",
        ] {
            assert!(check_dial(bad).is_err(), "{bad}");
        }
        assert!(check_segment("server", "srv0").is_ok());
        assert!(check_segment("server", "a/b").is_err());
    }

    #[test]
    fn admin_address_matching() {
        assert!(same_addr("127.0.0.1:2019", "localhost:2019"));
        assert!(same_addr("[::1]:2019", "localhost:2019"));
        assert!(same_addr("127.0.0.2:2019", "localhost:2019"));
        assert!(same_addr("127.255.0.1:2019", "127.0.0.1:2019"));
        assert!(same_addr("[::ffff:127.0.0.1]:2019", "localhost:2019"));
        assert!(same_addr("10.0.0.16:2019", "[::ffff:0.0.0.0]:2019"));
        assert!(same_addr("10.0.0.16:2019", "0.0.0.0:2019"));
        assert!(same_addr("10.0.0.16:2019", ":2019"));
        assert!(!same_addr("10.0.0.16:2019", "localhost:2019"));
        assert!(!same_addr("127.0.0.1:2020", "localhost:2019"));
        assert!(same_addr("unix//run/caddy.sock", "unix//run/caddy.sock"));
    }

    #[test]
    fn guard_refuses_the_admin_api_and_the_endpoints_own_host() {
        let cfg = json!({});
        let ups = |u: &str| vec![u.to_string()];
        assert!(guard_self(
            &cfg,
            "http://localhost:2019",
            "a.example.com",
            &ups("10.0.0.6:80")
        )
        .is_ok());
        assert!(guard_self(
            &cfg,
            "http://localhost:2019",
            "a.example.com",
            &ups("127.0.0.1:2019")
        )
        .is_err());
        let custom = json!({"admin": {"listen": "tcp/10.0.0.16:2999"}});
        assert!(guard_self(&custom, "http://x", "a.example.com", &ups("10.0.0.16:2999")).is_err());
        let base = "https://caddy-admin.example.com/";
        assert!(guard_self(&cfg, base, "caddy-admin.example.com", &ups("10.0.0.6:80")).is_err());
        assert!(guard_self(&cfg, base, "*.example.com", &ups("10.0.0.6:80")).is_err());
        assert!(guard_self(
            &cfg,
            "http://10.0.0.16:2019",
            "a.example.com",
            &ups("10.0.0.16:2019")
        )
        .is_err());
    }

    #[test]
    fn guard_protects_a_proxied_admin_endpoint() {
        let cfg = json!({});
        let base = "https://caddy.scottkey.me";
        let ups = |u: &str| vec![u.to_string()];
        let e = guard_self(&cfg, base, "caddy.scottkey.me", &ups("10.0.0.6:80"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("admin API"), "{e}");
        assert!(guard_self(&cfg, base, "a.scottkey.me", &ups("127.0.0.1:2019")).is_err());
        assert!(guard_self(&cfg, base, "a.scottkey.me", &ups("10.0.0.6:80")).is_ok());
    }

    #[test]
    fn admin_config_load_is_warned_about() {
        assert!(config_warnings(&json!({})).is_empty());
        let w = config_warnings(&json!({"admin": {"config": {"load": {"module": "http"}}}}));
        assert!(w[0].contains("admin.config.load"), "{w:?}");
    }

    use plugin_toolkit::serde_json::json;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Db {
        rows: Vec<Value>,
        secrets: Vec<(String, String)>,
        ops: Vec<String>,
        fail_insert: Option<String>,
        fail_secret_set: bool,
        update_misses: bool,
    }

    fn text(row: &Value, col: &str) -> String {
        row[col]["v"].as_str().unwrap_or_default().to_string()
    }

    fn with_db<T>(db: &Arc<Mutex<Db>>, f: impl FnOnce() -> T) -> T {
        let db = db.clone();
        plugin_toolkit::capsink::with_cap_sink(
            Box::new(move |cap: &str, req: &str| {
                let req: Value = plugin_toolkit::serde_json::from_str(req).unwrap();
                let mut db = db.lock().unwrap();
                let op = req["op"].as_str().unwrap().to_string();
                db.ops.push(format!("{cap}:{op}"));
                match (cap, op.as_str()) {
                    ("db.op", "list") => Ok(json!({"rows": db.rows, "affected": 0}).to_string()),
                    ("db.op", "insert") => {
                        if let Some(e) = db.fail_insert.clone() {
                            return Err(e);
                        }
                        db.rows.push(req["row"].clone());
                        Ok(json!({"rows": [], "affected": 1}).to_string())
                    }
                    ("db.op", "update") => {
                        let id = text(&req["row"], "id");
                        let misses = db.update_misses;
                        let hit = db.rows.iter_mut().find(|r| text(r, "id") == id);
                        match hit {
                            Some(r) if !misses => {
                                *r = req["row"].clone();
                                Ok(json!({"rows": [], "affected": 1}).to_string())
                            }
                            _ => Ok(json!({"rows": [], "affected": 0}).to_string()),
                        }
                    }
                    ("db.op", "delete") => {
                        let key = req["key"].as_str().unwrap().to_string();
                        let before = db.rows.len();
                        db.rows.retain(|r| text(r, "id") != key);
                        Ok(json!({"rows": [], "affected": before - db.rows.len()}).to_string())
                    }
                    ("secret.op", "set") => {
                        if db.fail_secret_set {
                            return Err("secret store offline".into());
                        }
                        let kv = (
                            req["name"].as_str().unwrap().to_string(),
                            req["value"].as_str().unwrap().to_string(),
                        );
                        db.secrets.push(kv);
                        Ok(json!({"value": null, "found": true}).to_string())
                    }
                    ("secret.op", "delete") => {
                        Ok(json!({"value": null, "found": true}).to_string())
                    }
                    _ => Err(format!("unexpected {cap}:{op}")),
                }
            }),
            f,
        )
    }

    fn ctx() -> ToolCtx {
        let cfg = Arc::new(plugin_toolkit::contract::config::Config::load().unwrap());
        ToolCtx::new(cfg)
    }

    fn run<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    fn create_args() -> CreateArgs {
        CreateArgs {
            name: "edge".into(),
            api_key: "k1".into(),
            routes: vec![],
        }
    }

    fn update_args() -> UpdateArgs {
        UpdateArgs {
            name: "edge".into(),
            api_key: None,
            routes: vec![],
            enabled: None,
        }
    }

    fn seeded() -> Arc<Mutex<Db>> {
        let db = Arc::new(Mutex::new(Db::default()));
        with_db(&db, || {
            run(caddy_create(create_args(), &ctx())).ok().unwrap()
        });
        db.lock().unwrap().ops.clear();
        db
    }

    fn adopted_db() -> Arc<Mutex<Db>> {
        let db = seeded();
        with_db(&db, || {
            let mut row = endpoint_db::require("edge").unwrap();
            row.persist_ready = Some(true);
            row.host_confirmed = Some(true);
            assert!(endpoint_db::update(&row).unwrap());
        });
        db.lock().unwrap().ops.clear();
        db
    }

    #[test]
    fn create_stores_row_and_secret_without_adoption() {
        let db = Arc::new(Mutex::new(Db::default()));
        let out = with_db(&db, || {
            run(caddy_create(create_args(), &ctx())).ok().unwrap()
        });
        assert_eq!(out.endpoint.name, "edge");
        assert!(out.endpoint.enabled);
        assert_eq!(out.endpoint.persist_ready, None);
        assert_eq!(out.endpoint.host_confirmed, None);
        let db = db.lock().unwrap();
        assert_eq!(db.rows.len(), 1);
        assert_eq!(db.secrets.len(), 1);
        assert!(db.secrets[0].0.ends_with("api_key"), "{:?}", db.secrets);
        assert_eq!(db.secrets[0].1, "k1");
    }

    #[test]
    fn create_maps_duplicate_name_to_conflict() {
        let db = Arc::new(Mutex::new(Db {
            fail_insert: Some(
                "UNIQUE constraint failed: endpoints.provider, endpoints.name".into(),
            ),
            ..Db::default()
        }));
        let e = with_db(&db, || {
            run(caddy_create(create_args(), &ctx())).err().unwrap()
        });
        let e = format!("{e:#}");
        assert!(e.contains("caddy endpoint 'edge' already exists"), "{e}");
        assert!(e.contains("caddy.update"), "{e}");
        assert!(db.lock().unwrap().secrets.is_empty());
    }

    #[test]
    fn create_passes_through_other_insert_errors() {
        let db = Arc::new(Mutex::new(Db {
            fail_insert: Some("disk full".into()),
            ..Db::default()
        }));
        let e = with_db(&db, || {
            run(caddy_create(create_args(), &ctx())).err().unwrap()
        });
        let e = format!("{e:#}");
        assert!(e.contains("disk full"), "{e}");
        assert!(!e.contains("already exists"), "{e}");
    }

    #[test]
    fn create_rolls_back_row_when_secret_store_fails() {
        let db = Arc::new(Mutex::new(Db {
            fail_secret_set: true,
            ..Db::default()
        }));
        let e = with_db(&db, || {
            run(caddy_create(create_args(), &ctx())).err().unwrap()
        });
        assert!(format!("{e:#}").contains("secret store offline"), "{e:#}");
        let db = db.lock().unwrap();
        assert!(db.rows.is_empty(), "row left behind: {:?}", db.rows);
        assert!(db.ops.iter().any(|o| o == "db.op:delete"), "{:?}", db.ops);
    }

    #[test]
    fn update_reports_applied_fields_in_order() {
        let db = seeded();
        let args = UpdateArgs {
            api_key: Some("k2".into()),
            routes: vec![route::parse_route("lan=http://10.0.0.5:2019").unwrap()],
            enabled: Some(false),
            ..update_args()
        };
        let out = with_db(&db, || run(caddy_update(args, &ctx())).ok().unwrap());
        assert_eq!(out.applied, ["api_key", "routes", "enabled"]);
        assert!(!out.endpoint.enabled);
        assert_eq!(out.endpoint.routes.len(), 1);
        let db = db.lock().unwrap();
        assert_eq!(db.secrets.last().unwrap().1, "k2");
    }

    #[test]
    fn update_applies_only_given_fields() {
        let db = seeded();
        let args = UpdateArgs {
            enabled: Some(false),
            ..update_args()
        };
        let out = with_db(&db, || run(caddy_update(args, &ctx())).ok().unwrap());
        assert_eq!(out.applied, ["enabled"]);
    }

    #[test]
    fn update_without_fields_is_an_error() {
        let db = seeded();
        let e = with_db(&db, || {
            run(caddy_update(update_args(), &ctx())).err().unwrap()
        });
        assert!(e.to_string().contains("no fields to update"), "{e}");
        assert!(!db.lock().unwrap().ops.iter().any(|o| o == "db.op:update"));
    }

    #[test]
    fn update_errors_when_no_row_changes() {
        let db = seeded();
        db.lock().unwrap().update_misses = true;
        let args = UpdateArgs {
            enabled: Some(false),
            ..update_args()
        };
        let e = with_db(&db, || run(caddy_update(args, &ctx())).err().unwrap());
        assert!(e.to_string().contains("no row change for `edge`"), "{e}");
        assert!(!db.lock().unwrap().ops.iter().any(|o| o == "secret.op:set"));
    }

    #[test]
    fn save_adoption_keeps_fields_changed_during_adopt() {
        let db = seeded();
        with_db(&db, || {
            let args = UpdateArgs {
                routes: vec![route::parse_route("lan=http://10.0.0.5:2019").unwrap()],
                ..update_args()
            };
            run(caddy_update(args, &ctx())).ok().unwrap();
            save_adoption("edge", true, false).unwrap();
            let row = endpoint_db::require("edge").unwrap();
            assert_eq!(row.routes.len(), 1);
            assert_eq!(row.persist_ready, Some(true));
            assert_eq!(row.host_confirmed, Some(true));
        });
    }

    #[test]
    fn save_adoption_records_state_when_disabled_mid_adopt() {
        let db = seeded();
        with_db(&db, || {
            let args = UpdateArgs {
                enabled: Some(false),
                ..update_args()
            };
            run(caddy_update(args, &ctx())).ok().unwrap();
            save_adoption("edge", true, false).unwrap();
            let row = endpoint_db::get("edge").unwrap().unwrap();
            assert!(!row.enabled);
            assert_eq!(row.persist_ready, Some(true));
            assert_eq!(row.host_confirmed, Some(true));
        });
    }

    #[test]
    fn reconcile_clears_contradicted_adoption() {
        let db = adopted_db();
        with_db(&db, || {
            let mut w = Vec::new();
            reconcile_adoption(
                "edge",
                Adoption::HostConfirmed,
                Adoption::NotAdopted,
                false,
                &mut w,
            );
            assert!(w.is_empty(), "{w:?}");
            let row = endpoint_db::require("edge").unwrap();
            assert_eq!(row.persist_ready, None);
            assert_eq!(row.host_confirmed, None);
        });
    }

    #[test]
    fn reconcile_keeps_adoption_on_dry_run() {
        let db = adopted_db();
        with_db(&db, || {
            let mut w = Vec::new();
            reconcile_adoption(
                "edge",
                Adoption::HostConfirmed,
                Adoption::NotAdopted,
                true,
                &mut w,
            );
            assert!(w.is_empty(), "{w:?}");
        });
        assert!(db.lock().unwrap().ops.is_empty());
    }

    #[test]
    fn reconcile_keeps_when_stored_not_adopted_or_effective_adopted() {
        let db = adopted_db();
        with_db(&db, || {
            let mut w = Vec::new();
            reconcile_adoption(
                "edge",
                Adoption::NotAdopted,
                Adoption::NotAdopted,
                false,
                &mut w,
            );
            assert!(w.is_empty(), "{w:?}");
            reconcile_adoption(
                "edge",
                Adoption::PersistReady,
                Adoption::PersistReady,
                false,
                &mut w,
            );
            assert!(w.is_empty(), "{w:?}");
        });
        assert!(db.lock().unwrap().ops.is_empty());
    }

    fn create_args_from(body: Value) -> RouteCreateArgs {
        plugin_toolkit::serde_json::from_value(body).unwrap()
    }

    #[test]
    fn upstream_accepts_a_comma_separated_string() {
        let args = create_args_from(json!({
            "name": "edge",
            "host": "orca.example.com",
            "upstream": "10.0.0.6:12000, 10.0.0.7:12000,10.0.0.8:12000",
        }));
        assert_eq!(
            args.upstream,
            ["10.0.0.6:12000", "10.0.0.7:12000", "10.0.0.8:12000"]
        );
    }

    #[test]
    fn upstream_accepts_a_list() {
        let args = create_args_from(json!({
            "name": "edge",
            "host": "orca.example.com",
            "upstream": ["10.0.0.6:12000", "10.0.0.7:12000"],
        }));
        assert_eq!(args.upstream, ["10.0.0.6:12000", "10.0.0.7:12000"]);
    }

    #[test]
    fn upstream_comma_list_parses_from_the_command_line() {
        use plugin_toolkit::clap::{Args, Command, FromArgMatches};
        let matches = RouteSetArgs::augment_args(Command::new("route.set"))
            .try_get_matches_from([
                "route.set",
                "--name",
                "edge",
                "--host",
                "orca.example.com",
                "--upstream",
                "10.0.0.6:12000,10.0.0.7:12000",
                "--lb-policy",
                "round_robin",
                "--health-uri",
                "/api/health",
            ])
            .unwrap();
        let args = RouteSetArgs::from_arg_matches(&matches).unwrap();
        assert_eq!(args.upstream, ["10.0.0.6:12000", "10.0.0.7:12000"]);
        assert_eq!(args.balancing.lb_policy, Some(routes::LbPolicy::RoundRobin));
        assert_eq!(args.balancing.health_uri.as_deref(), Some("/api/health"));
    }

    fn upstream_through_cli(value: &str) -> Result<Vec<String>> {
        use plugin_toolkit::clap::{Args, Command, FromArgMatches};
        let matches = RouteCreateArgs::augment_args(Command::new("route.create"))
            .try_get_matches_from([
                "route.create",
                "--name",
                "edge",
                "--host",
                "orca.example.com",
                "--upstream",
                value,
            ])?;
        normalize_upstreams(&RouteCreateArgs::from_arg_matches(&matches)?.upstream)
    }

    fn upstream_through_serde(upstream: Value) -> std::result::Result<Vec<String>, String> {
        plugin_toolkit::serde_json::from_value::<RouteCreateArgs>(json!({
            "name": "edge",
            "host": "orca.example.com",
            "upstream": upstream,
        }))
        .map(|args| args.upstream)
        .map_err(|e| e.to_string())
    }

    fn assert_cli_and_serde_agree(text: &str) -> std::result::Result<Vec<String>, String> {
        let from_cli = upstream_through_cli(text).map_err(|e| e.to_string());
        let from_serde = upstream_through_serde(json!(text));
        match (&from_cli, &from_serde) {
            (Ok(cli), Ok(serde)) => assert_eq!(cli, serde),
            (Err(cli), Err(serde)) => assert!(
                serde.starts_with(cli.as_str()),
                "cli: {cli}\nserde: {serde}"
            ),
            _ => panic!("cli and serde disagree on {text:?}: {from_cli:?} vs {from_serde:?}"),
        }
        from_serde
    }

    #[test]
    fn upstream_with_an_empty_entry_is_rejected_by_cli_and_serde() {
        let error = assert_cli_and_serde_agree("a:1,,b:2").unwrap_err();
        assert!(error.contains("empty entry"), "{error}");
    }

    #[test]
    fn upstream_of_only_blanks_is_rejected_by_cli_and_serde() {
        let error = assert_cli_and_serde_agree(" , ").unwrap_err();
        assert!(error.contains("empty entry (\" \")"), "{error}");
    }

    #[test]
    fn upstream_listed_twice_is_rejected_by_cli_and_serde() {
        let error = assert_cli_and_serde_agree("a:1, a:1").unwrap_err();
        assert!(
            error.contains("\"a:1\" is listed more than once"),
            "{error}"
        );
    }

    #[test]
    fn upstream_comma_string_trims_identically_through_cli_and_serde() {
        assert_eq!(
            assert_cli_and_serde_agree(" a:1 , b:2").unwrap(),
            ["a:1", "b:2"]
        );
    }

    #[test]
    fn upstream_list_entries_are_not_re_split() {
        let error = upstream_through_serde(json!(["a:1,b:2", "c:3"])).unwrap_err();
        assert!(error.contains("\"a:1,b:2\" contains a comma"), "{error}");
        let error = upstream_through_serde(json!(["a:1", " ", "c:3"])).unwrap_err();
        assert!(error.contains("empty entry"), "{error}");
        let error = upstream_through_serde(json!(["a:1", "a:1"])).unwrap_err();
        assert!(error.contains("listed more than once"), "{error}");
    }

    #[test]
    fn upstream_of_the_wrong_type_names_the_expected_shape() {
        let error = upstream_through_serde(json!(12000)).unwrap_err();
        assert!(
            error.contains("expected a list of upstream addresses or one comma-separated string"),
            "{error}"
        );
        let error = upstream_through_serde(json!(["a:1", 12000])).unwrap_err();
        assert!(error.contains("expected a string"), "{error}");
    }

    #[test]
    fn balancing_options_deserialize_alongside_route_fields() {
        let args = create_args_from(json!({
            "name": "edge",
            "host": "orca.example.com",
            "upstream": "10.0.0.6:12000,10.0.0.7:12000",
            "lb_policy": "least_conn",
            "health_uri": "/api/health",
            "health_interval": "15s",
            "health_timeout": "2s",
            "fail_duration": "1m",
            "try_duration": "250ms",
        }));
        let balancing = args.balancing.resolve(2).unwrap().unwrap();
        assert_eq!(
            balancing,
            routes::Balancing {
                policy: routes::LbPolicy::LeastConn,
                try_duration: "250ms".into(),
                fail_duration: "1m".into(),
                active_health: Some(routes::ActiveHealth {
                    uri: "/api/health".into(),
                    interval: "15s".into(),
                    timeout: "2s".into(),
                }),
            }
        );
    }

    #[test]
    fn several_upstreams_default_to_preferred_order() {
        let balancing = BalancingArgs::default().resolve(2).unwrap().unwrap();
        assert_eq!(
            balancing,
            routes::Balancing {
                policy: routes::LbPolicy::First,
                try_duration: "5s".into(),
                fail_duration: "30s".into(),
                active_health: None,
            }
        );
    }

    #[test]
    fn health_uri_fills_in_default_interval_and_timeout() {
        let args = BalancingArgs {
            health_uri: Some("/api/health".into()),
            ..BalancingArgs::default()
        };
        let health = args.resolve(2).unwrap().unwrap().active_health.unwrap();
        assert_eq!(
            (health.interval.as_str(), health.timeout.as_str()),
            ("10s", "3s")
        );
    }

    #[test]
    fn a_lone_upstream_without_options_gets_no_balancing() {
        assert_eq!(BalancingArgs::default().resolve(1).unwrap(), None);
        let with_health = BalancingArgs {
            health_uri: Some("/healthz".into()),
            ..BalancingArgs::default()
        };
        assert!(with_health.resolve(1).unwrap().is_some());
    }

    #[test]
    fn balancing_rejects_bad_durations_and_paths() {
        let bad_duration = BalancingArgs {
            try_duration: Some("5 seconds".into()),
            ..BalancingArgs::default()
        };
        assert!(bad_duration.resolve(2).is_err());
        let relative_uri = BalancingArgs {
            health_uri: Some("api/health".into()),
            ..BalancingArgs::default()
        };
        assert!(relative_uri.resolve(2).is_err());
        let interval_without_uri = BalancingArgs {
            health_interval: Some("10s".into()),
            ..BalancingArgs::default()
        };
        assert!(interval_without_uri.resolve(2).is_err());
        for good in ["500ms", "10s", "1m30s", "1.5h", "1d"] {
            assert!(is_caddy_duration(good), "{good}");
        }
        for bad in ["", "10", "s", "10x", "-1s"] {
            assert!(!is_caddy_duration(bad), "{bad}");
        }
    }

    #[test]
    fn balancing_rejects_zero_durations_that_break_failover() {
        let zero_fail = BalancingArgs {
            fail_duration: Some("0s".into()),
            ..BalancingArgs::default()
        };
        assert!(zero_fail.resolve(2).is_err());
        let zero_try = BalancingArgs {
            try_duration: Some("0ms".into()),
            ..BalancingArgs::default()
        };
        assert!(zero_try.resolve(2).is_err());
        assert!(zero_try.resolve(1).unwrap().is_some());
        assert!(is_zero_duration("0m0.0s"));
        assert!(!is_zero_duration("0m1s"));
    }

    #[test]
    fn balancing_trims_health_uri() {
        let padded = BalancingArgs {
            health_uri: Some("  /healthz ".into()),
            ..BalancingArgs::default()
        };
        let balancing = padded.resolve(2).unwrap().unwrap();
        assert_eq!(balancing.active_health.unwrap().uri, "/healthz");
    }
}
