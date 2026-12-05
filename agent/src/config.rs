use anyhow::{bail, Context, Result};
use reqwest::Url;
use serde::{Deserialize, Deserializer};
use std::{env, fs, path::PathBuf};

#[derive(Deserialize)]
pub struct Config {
    #[serde(deserialize_with = "panel_url")]
    pub panel_url: Url,
    pub node_token: String,
    #[serde(default = "interval")]
    pub sync_interval_secs: u64,
    #[serde(default = "bin")]
    pub singbox_bin: PathBuf,
    #[serde(default = "core_config")]
    pub singbox_config_path: PathBuf,
    #[serde(default = "stats")]
    pub singbox_stats_addr: String,
    #[serde(default = "state_dir")]
    pub state_dir: PathBuf,
    pub base_config_path: Option<PathBuf>,
    pub ota_public_key: Option<String>,
    pub reload_command: Option<CommandSpec>,
    pub stop_command: Option<CommandSpec>,
    #[serde(default)]
    pub reload_mode: ReloadMode,
    #[serde(default = "default_true")]
    pub probe_enabled: bool,
    #[serde(default = "default_probe_interval")]
    pub probe_interval_secs: u64,
    #[serde(default = "default_probe_timeout")]
    pub probe_timeout_secs: u64,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum CommandSpec {
    Shell(String),
    Args(Vec<String>),
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReloadMode {
    #[default]
    Restart,
    Sighup,
}

fn interval() -> u64 {
    60
}
fn bin() -> PathBuf {
    "/usr/local/bin/sing-box".into()
}
fn core_config() -> PathBuf {
    "/etc/sing-box/config.json".into()
}
fn stats() -> String {
    "http://127.0.0.1:10085".into()
}
fn state_dir() -> PathBuf {
    "/var/lib/singplane-agent".into()
}
fn default_true() -> bool {
    true
}
fn default_probe_interval() -> u64 {
    21600
}
fn default_probe_timeout() -> u64 {
    6
}

fn panel_url<'de, D: Deserializer<'de>>(d: D) -> Result<Url, D::Error> {
    use serde::de::Error;
    let url = Url::parse(&String::deserialize(d)?)
        .map_err(|e| D::Error::custom(format!("invalid panel_url: {e}")))?;
    let local_http = url.scheme() == "http"
        && matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    if url.scheme() != "https" && !local_http {
        return Err(D::Error::custom(
            "panel_url requires HTTPS (HTTP is allowed only on localhost, 127.0.0.1 or [::1])",
        ));
    }
    Ok(url)
}

impl Config {
    pub fn load() -> Result<Self> {
        let mut args = env::args_os().skip(1);
        let path: PathBuf = match args.next() {
            Some(flag) if flag == "--config" => {
                args.next().context("missing --config path")?.into()
            }
            None => env::var_os("SINGPLANE_AGENT_CONFIG")
                .map(PathBuf::from)
                .unwrap_or_else(|| "/etc/singplane-agent/config.json".into()),
            _ => bail!("usage: singplane-agent [--config PATH | --version | -V]"),
        };
        if args.next().is_some() {
            bail!("usage: singplane-agent [--config PATH | --version | -V]");
        }
        let config: Self = serde_json::from_slice(
            &fs::read(&path).with_context(|| format!("read {}", path.display()))?,
        )?;
        if config.node_token.trim().is_empty() || config.sync_interval_secs == 0 {
            bail!("node_token and a positive sync_interval_secs are required");
        }
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_https_and_loopback_http_panel_urls_are_accepted() {
        let parse = |url: &str| {
            serde_json::from_value::<Config>(json!({
                "panel_url": url, "node_token": "test"
            }))
        };
        for url in [
            "https://panel.example/base",
            "http://localhost:8080",
            "http://127.0.0.1",
            "http://[::1]:80",
        ] {
            assert!(parse(url).is_ok(), "{url}");
        }
        for url in [
            "http://panel.example",
            "http://127.0.0.2",
            "http://localhost.example",
            "http://localhost@panel.example",
            "ftp://localhost",
            "file:///tmp/config",
        ] {
            assert!(
                parse(url)
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("panel_url requires HTTPS"),
                "{url}"
            );
        }
    }
}
