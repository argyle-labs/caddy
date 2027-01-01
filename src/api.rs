use plugin_toolkit::api_client::ApiClientBuilder;
use plugin_toolkit::prelude::*;
use plugin_toolkit::reqwest::header::HeaderValue;
use plugin_toolkit::reqwest::{Client as HttpClient, RequestBuilder};
use plugin_toolkit::secrets::Secret;
use plugin_toolkit::serde_json::{self, Value};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

const REQUEST_TIMEOUT_SECS: u64 = 30;
const ERROR_EXCERPT: usize = 256;

pub struct Caddy {
    base_url: String,
    api_key: Option<Secret<String>>,
    http: HttpClient,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub config: Value,
    pub etag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict;

impl std::fmt::Display for Conflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("POST /config/: config changed concurrently (HTTP 412)")
    }
}

impl std::error::Error for Conflict {}

impl Caddy {
    pub fn new(base_url: &str, api_key: Option<Secret<String>>) -> Result<Self> {
        let api_key = api_key.filter(|k| !k.expose_secret().is_empty());
        let mut builder =
            ApiClientBuilder::new().timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS));
        if let Some(key) = &api_key {
            builder = builder.bearer(key);
        }
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key,
            http: builder.build()?,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn config_url(&self) -> String {
        format!("{}/config/", self.base_url)
    }

    async fn send(&self, req: RequestBuilder, op: &str) -> Result<(Option<String>, String)> {
        let resp = req
            .send()
            .await
            .map_err(|e| anyhow!("{op}: {}", self.excerpt(&e.to_string())))?;
        let status = resp.status().as_u16();
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let body = resp
            .text()
            .await
            .map_err(|e| anyhow!("{op}: {}", self.excerpt(&e.to_string())))?;
        if status == 412 {
            return Err(Conflict.into());
        }
        if !(200..300).contains(&status) {
            bail!("{op}: HTTP {status} {}", self.excerpt(&body));
        }
        Ok((etag, body))
    }

    pub async fn config(&self) -> Result<Snapshot> {
        let (etag, body) = self
            .send(self.http.get(self.config_url()), "GET /config/")
            .await?;
        let config = match body.trim() {
            "" | "null" => json!({}),
            text => serde_json::from_str(text)
                .map_err(|e| anyhow!("GET /config/: unexpected response: {e}"))?,
        };
        Ok(Snapshot { config, etag })
    }

    pub async fn replace(&self, config: &Value, etag: Option<&str>) -> Result<()> {
        let mut req = self
            .http
            .post(self.config_url())
            .header("cache-control", HeaderValue::from_static("must-revalidate"))
            .json(config);
        if let Some(tag) = etag {
            let tag: HeaderValue = tag.parse().map_err(|_| anyhow!("invalid etag"))?;
            req = req.header("if-match", tag);
        }
        self.send(req, "POST /config/").await.map(drop)
    }

    pub async fn edit(&self, change: impl Fn(&mut Value) -> Result<()>) -> Result<()> {
        const ATTEMPTS: usize = 3;
        for _ in 0..ATTEMPTS {
            let snap = self.config().await?;
            let mut config = snap.config.clone();
            change(&mut config)?;
            if config == snap.config {
                return Ok(());
            }
            match self.replace(&config, snap.etag.as_deref()).await {
                Err(e) if e.downcast_ref::<Conflict>().is_some() => continue,
                other => return other,
            }
        }
        Err(Conflict.into())
    }

    fn excerpt(&self, text: &str) -> String {
        let key = self
            .api_key
            .as_ref()
            .map_or("", |k| k.expose_secret().as_str());
        let text = plugin_toolkit::scrub::redact_values(text.trim(), &[key]);
        let text = plugin_toolkit::logging::scrub(&text);
        text.chars().take(ERROR_EXCERPT).collect()
    }
}

fn valid_label(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 63
        && !l.starts_with('-')
        && !l.ends_with('-')
        && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

pub fn valid_hostname(h: &str) -> bool {
    h.len() <= 253 && h.split('.').all(valid_label)
}

pub fn check_host(host: &str) -> Result<()> {
    let bare = host.strip_prefix("*.").unwrap_or(host);
    if !host.is_ascii() || host != host.to_ascii_lowercase() || !valid_hostname(bare) {
        bail!("invalid host {host:?}: use lowercase punycode (xn--) names");
    }
    Ok(())
}

pub fn check_dial(dial: &str) -> Result<()> {
    let bad = || anyhow!("invalid upstream {dial:?}: expected host:port or [ipv6]:port");
    let (host, port) = dial.rsplit_once(':').ok_or_else(bad)?;
    if port.parse::<u16>().map_or(true, |p| p == 0) {
        return Err(bad());
    }
    let ok = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(v6) => v6.parse::<Ipv6Addr>().is_ok(),
        None => host.parse::<Ipv4Addr>().is_ok() || valid_hostname(host),
    };
    if !ok {
        return Err(bad());
    }
    Ok(())
}
