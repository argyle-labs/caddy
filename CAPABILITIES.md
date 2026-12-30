# caddy — service backend

Pure-Rust plugin (**no bash/compose/provision scripts**) that drives an
already-running Caddy instance over its **admin API** (default `:2019`). The
HTTP client rides orca's `http.request` capability (`delegated-http`), so the
plugin links no reqwest/rustls. Optional bearer token for an authenticating proxy in
front of the admin API.

One binary regiThe binary registers one facet, a `ServiceBackend`, and no tools.

## Library code (no tool registration)
- [x] endpoint registry table (`#[endpoint_resource]`, all CRUD tools skipped);
      `routes` fallback list + optional `#[secret]` `api_key`
- [x] `status` — servers, route count, upstream count or the reason it failed, warnings
- [x] `redact_value` / `redact_config` — current config, redacted (plus the redacted pointers)
- [x] `persist` — `admin.config.persist` back to `true`
- [x] `adopt_endpoint` — persist on, endpoint marked `persistReady`, `confirm_host` marks `hostConfirmed`; returns `requiredHostChange`
- [x] `routes::list_routes` — reverse-proxy routes, including hosts nested in subroutes
- [x] `set_endpoint_route` / `create_endpoint_route` — route + TLS coverage in one `If-Match` write
- [x] `delete_endpoint_route` — remove a host's route; shared routes only lose the host
- [x] `ensure_endpoint_tls` — TLS coverage plus `certificates.automate` for a host with no route
- [x] `reload` — guarded `POST /config/` of the running config

Writes take `dry_run` and return the computed plan without writing. 412
conflicts are retried up to 3 times from a fresh snapshot. Nothing returns
secrets. These wait on the route-realizer seam (with TLS on the route); once it
lands on orca main the route and TLS writes implement it.

end (`service.*`)
- [x] declares runtimes (docker/podman/lxc/vm), capabilities
      (deploy/backup/restore/configure/status), default port, and `data_paths`
      (`/config`, `/data`) for the generic pluggable backup
- [ ] `workload_spec` / `configure` / `status` — planned (currently
      `ServiceError::unimplemented`)

## Provided generically by orca (NO code here)
- endpoint reachability resolution (`route::resolve_reachable` over the `routes` list)
- secret storage/resolution (`caddy.<endpoint>.api_key`)
- backup / restore of `data_paths`
