plugin_toolkit::instrument::bootstrap!();

fn main() -> plugin_toolkit::anyhow::Result<()> {
    plugin_toolkit::plugin::Plugin::named("caddy")
        .service(caddy::CaddyBackend::new("caddy"))
        .serve()
}
