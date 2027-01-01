plugin_toolkit::instrument::bootstrap!();

use plugin_toolkit::contract::proxy::ProxyRoutes;
use plugin_toolkit::plugin::PluginServer;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    PluginServer::named("caddy", plugin_toolkit::plugin_version!())
        .instance_config::<caddy::instance::CaddyInstance>()
        .service(caddy::CaddyBackend::new("caddy"))
        .proxy_backend(caddy::proxy::CaddyProxy)
        .route_realizer(ProxyRoutes(caddy::proxy::CaddyProxy))
        .cert_provider(caddy::cert::CaddyCerts)
        .diagnostics(caddy::diagnostics::CaddyDiagnostics)
        .serve()
}
