# caddy plugin — roadmap

The admin-API client is implemented as library code; the plugin registers no
tools and reaches the orca API only through generic seams.

## Control & configure Caddy — via the admin API on `:2019`

Implemented (library code over the JSON config):

- **Reverse-proxy routes** — a `route` = hostname → upstream(s) (`host:port`):
  `routes::list_routes`, `set_endpoint_route` (idempotent upsert),
  `create_endpoint_route`, `delete_endpoint_route`. Edits are surgical
  (`PATCH /config/apps`).
- **Read config** — `redact_value` / `redact_config` over `GET /config/`.
- **Reload** — `reload` re-applies the running config (`POST /config/` with `If-Match` and `Cache-Control: must-revalidate`).
- **Status** — `status` (server/route/upstream counts).
- **TLS coverage** — `ensure_endpoint_tls`, also run by `set_endpoint_route`.
- **Persist / adopt** — `persist`, `adopt_endpoint`.

Waiting on orca core:

- **Route-realizer seam** with TLS on the route — the route and TLS writes
  above implement it once it lands on orca main.

Not yet implemented — captured so the intent isn't lost:

- **TLS-backend per route** (self-signed skip-verify), **header rewrites**, and
  other per-route handler knobs beyond the plain reverse_proxy upstream.
- **DNS-01 / wildcard certs** — create a DNS-01 policy and surface cert status.
  Building Caddy *with* a DNS-provider plugin is a deploy-time concern (needs
  in-guest exec), out of scope for this operational surface.
- **Validate / adapt** — `POST /adapt` to render+validate a Caddyfile before
  applying.
- Service-backend `workload_spec` / `configure` / `status`.
