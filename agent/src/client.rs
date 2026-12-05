use crate::{
    activity::ActiveClientObservation,
    agent_ota::AgentUpdate,
    config::Config,
    ota::CoreUpdate,
    probe::{ProbeConfig, ProbeResult},
    singbox::Desired,
    storage::Traffic,
};
use anyhow::{ensure, Context, Result};
use reqwest::{redirect::Policy, Client, StatusCode, Url};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{BufReader, Seek, Write},
    time::Duration,
};
use tokio::{net::TcpStream, time::timeout};

const MAX_SYNC_BYTES: usize = 4 * 1024 * 1024;

pub struct Panel {
    client: Client,
    url: Url,
}

#[derive(Serialize)]
struct Request<'a> {
    report_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    lookup_report_id: Option<&'a str>,
    agent_version: &'static str,
    current_config_hash: &'a str,
    last_error: &'a str,
    sys_stats: SysStats<'a>,
    traffic: &'a [Traffic],
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    probe_results: &'a [ProbeResult],
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    active_clients: &'a [ActiveClientObservation],
}

#[derive(Serialize)]
struct SysStats<'a> {
    mem_rss_kb: u64,
    core_alive: bool,
    core_version: &'a str,
    arch: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_conns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_conns: Option<u64>,
}

#[derive(Deserialize)]
pub struct Response {
    ok: bool,
    pub need_sync: bool,
    #[serde(default)]
    pub config_hash: String,
    pub desired_state: Option<Desired>,
    pub core_update: Option<CoreUpdate>,
    pub agent_update: Option<AgentUpdate>,
    #[serde(default)]
    pub probe_requested_at: i64,
    #[serde(default)]
    pub probe_config: Option<ProbeConfig>,
    pub report_acknowledged: Option<bool>,
}

pub fn release_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

#[cfg(target_os = "linux")]
fn rss_kib() -> u64 {
    // statm reports pages. ARM64 installations can use 16 or 64 KiB pages.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let pages = fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|line| line.split_whitespace().nth(1)?.parse::<u64>().ok())
        .unwrap_or(0);
    pages.saturating_mul(u64::try_from(page_size).unwrap_or(0)) / 1024
}

#[cfg(not(target_os = "linux"))]
fn rss_kib() -> u64 {
    0
}

#[cfg(target_os = "linux")]
fn count_proc_net(path: &std::path::Path, tcp: bool) -> Option<u64> {
    use std::io::BufRead;
    let mut reader = BufReader::new(fs::File::open(path).ok()?);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut count = 0;
    loop {
        line.clear();
        if reader.read_line(&mut line).ok()? == 0 {
            return Some(count);
        }
        let state = line.split_whitespace().nth(3);
        if state == Some("01") || (!tcp && state == Some("07")) {
            count += 1;
        }
    }
}

#[cfg(target_os = "linux")]
pub fn tcp_udp_conns() -> (Option<u64>, Option<u64>) {
    let total = |v4: &str, v6: &str, tcp| {
        Some(count_proc_net(v4.as_ref(), tcp)? + count_proc_net(v6.as_ref(), tcp)?)
    };
    (
        total("/proc/net/tcp", "/proc/net/tcp6", true),
        total("/proc/net/udp", "/proc/net/udp6", false),
    )
}

#[cfg(not(target_os = "linux"))]
pub fn tcp_udp_conns() -> (Option<u64>, Option<u64>) {
    (None, None)
}

async fn core_alive(addr: &str) -> bool {
    let Ok(url) = Url::parse(addr) else {
        return false;
    };
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return false;
    };
    let host = host.trim_matches(['[', ']']);
    matches!(
        timeout(Duration::from_secs(2), TcpStream::connect((host, port))).await,
        Ok(Ok(_))
    )
}

impl Panel {
    pub async fn download(&self, address: &str) -> Result<reqwest::Response> {
        let url = Url::parse(address).context("invalid core download URL")?;
        ensure!(
            url.scheme() == self.url.scheme()
                && url.host() == self.url.host()
                && url.port_or_known_default() == self.url.port_or_known_default(),
            "core download URL must match the panel origin (scheme, host and port)"
        );
        let response = self
            .client
            .get(url)
            .timeout(Duration::from_secs(300))
            .send()
            .await
            .context("download sing-box")?;
        ensure!(
            response.status() == StatusCode::OK,
            "core download returned HTTP {}",
            response.status()
        );
        Ok(response)
    }

    pub fn new(config: &Config) -> Result<Self> {
        let _ = rustls_provider_rustcrypto_pq::provider().install_default();
        let client = Client::builder()
            .user_agent(env!("CARGO_PKG_NAME"))
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(20))
            .build()?;
        let mut url = config.panel_url.clone();
        url.set_path(&format!(
            "{}/api/v1/agent/sync",
            url.path().trim_end_matches('/')
        ));
        Ok(Self { client, url })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn sync(
        &self,
        config: &Config,
        batch: (&str, &[Traffic]),
        lookup_report_id: Option<&str>,
        hash: &str,
        error: &str,
        core_version: &str,
        probe_results: &[ProbeResult],
        active_clients: &[ActiveClientObservation],
        (tcp_conns, udp_conns): (Option<u64>, Option<u64>),
    ) -> Result<Response> {
        let sys_stats = SysStats {
            mem_rss_kb: rss_kib(),
            core_alive: core_alive(&config.singbox_stats_addr).await,
            core_version,
            arch: release_arch(),
            tcp_conns,
            udp_conns,
        };
        let mut request = Request {
            report_id: batch.0,
            lookup_report_id,
            agent_version: env!("CARGO_PKG_VERSION"),
            current_config_hash: hash,
            last_error: error,
            sys_stats,
            traffic: batch.1,
            probe_results,
            active_clients,
        };
        let send = |body: &Request<'_>| {
            self.client
                .post(self.url.clone())
                .bearer_auth(&config.node_token)
                .json(body)
                .send()
        };
        let mut response = send(&request).await.context("send panel sync")?;
        // Older panels reject unknown JSON fields. Keep synchronizing with the same
        // immutable report ID and retain the ambiguous legacy report until upgrade.
        if (lookup_report_id.is_some()
            || !probe_results.is_empty()
            || !active_clients.is_empty()
            || tcp_conns.is_some()
            || udp_conns.is_some())
            && response.status() == StatusCode::BAD_REQUEST
        {
            request.lookup_report_id = None;
            request.probe_results = &[];
            request.active_clients = &[];
            request.sys_stats.tcp_conns = None;
            request.sys_stats.udp_conns = None;
            response = send(&request)
                .await
                .context("retry panel sync without optional fields")?;
        }
        response
            .error_for_status_ref()
            .context("panel rejected sync")?;
        ensure!(
            response.status() == StatusCode::OK,
            "panel returned HTTP {}",
            response.status()
        );
        ensure!(
            response.content_length().unwrap_or(0) <= MAX_SYNC_BYTES as u64,
            "panel sync response exceeds 4 MiB"
        );
        // A large reply spills to a private temporary file so its input buffer
        // does not consume the node's RSS budget during decoding.
        let mut body = tempfile::spooled_tempfile(64 * 1024);
        let mut remaining = MAX_SYNC_BYTES;
        while let Some(chunk) = response
            .chunk()
            .await
            .context("read panel acknowledgement")?
        {
            ensure!(
                chunk.len() <= remaining,
                "panel sync response exceeds 4 MiB"
            );
            remaining -= chunk.len();
            body.write_all(&chunk)
                .context("buffer panel acknowledgement")?;
        }
        body.rewind()?;
        let ack: Response = serde_json::from_reader(BufReader::new(body))
            .context("decode panel acknowledgement")?;
        ensure!(ack.ok, "panel did not acknowledge report");
        Ok(ack)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn socket_counts_distinguish_empty_unavailable_and_active() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("table");
        assert_eq!(count_proc_net(&path, true), None);
        fs::write(&path, "sl local_address rem_address st\n")?;
        assert_eq!(count_proc_net(&path, false), Some(0));
        fs::write(&path, "header\n0: a b 01\n1: c d 07\n2: e f 0A\n")?;
        assert_eq!(count_proc_net(&path, true), Some(1));
        assert_eq!(count_proc_net(&path, false), Some(2));
        Ok(())
    }
}
