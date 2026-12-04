use crate::{
    activation::Artifact,
    config::{CommandSpec, Config, ReloadMode},
    storage::{write_candidate, Store, Traffic},
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs, path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    time::timeout,
};
use tonic::transport::Endpoint;

pub(crate) mod rpc {
    tonic::include_proto!("v2ray.core.app.stats.command");
}

fn list<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Vec<T>, D::Error> {
    Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
}

#[derive(Deserialize)]
pub struct Desired {
    core_type: String,
    #[serde(default = "listen_stats")]
    stats_listen: String,
    log_level: String,
    #[serde(deserialize_with = "list")]
    inbounds: Vec<Inbound>,
}

fn listen_stats() -> String {
    "127.0.0.1:10085".into()
}
fn direct() -> String {
    "direct".into()
}
fn https_port() -> u16 {
    443
}

#[derive(Deserialize)]
struct Inbound {
    protocol: String,
    tag: String,
    #[serde(default = "direct")]
    tag_suffix: String,
    listen: String,
    listen_port: u16,
    #[serde(default)]
    tls_sni: String,
    #[serde(default)]
    tls_cert_pem: String,
    #[serde(default)]
    tls_key_pem: String,
    #[serde(default, deserialize_with = "list")]
    tls_alpn: Vec<String>,
    #[serde(default)]
    reality_private_key: String,
    #[serde(default)]
    reality_short_id: String,
    #[serde(default)]
    reality_handshake_server: String,
    #[serde(default = "https_port")]
    reality_handshake_port: u16,
    #[serde(default, alias = "vless_flow")]
    flow: String,
    #[serde(default)]
    hy2_obfs: String,
    #[serde(default)]
    hy2_obfs_password: String,
    #[serde(default)]
    hy2_up_mbps: i64,
    #[serde(default)]
    hy2_down_mbps: i64,
    #[serde(deserialize_with = "list")]
    users: Vec<User>,
}

#[derive(Deserialize)]
struct User {
    uid: String,
    #[serde(default)]
    uuid: String,
    #[serde(default)]
    password: String,
}

fn valid_component(name: &str) -> bool {
    !name.is_empty() && !name.contains(['#', '>']) && !name.chars().any(char::is_control)
}

fn parse_stat(name: &str, value: i64) -> Option<Traffic> {
    let value = u64::try_from(value).ok().filter(|v| *v != 0)?;
    let (user, direction) = name.strip_prefix("user>>>")?.split_once(">>>traffic>>>")?;
    let (uid, suffix) = user.split_once('#').unwrap_or((user, "direct"));
    if !valid_component(uid) || !valid_component(suffix) {
        return None;
    }
    let (up, down) = match direction {
        "uplink" => (value, 0),
        "downlink" => (0, value),
        _ => return None,
    };
    Some(Traffic {
        uid: uid.into(),
        tag_suffix: suffix.into(),
        up,
        down,
    })
}

pub async fn collect(config: &Config) -> Result<Vec<Traffic>> {
    let endpoint = Endpoint::from_shared(config.singbox_stats_addr.clone())?
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(5));
    let mut client = rpc::stats_service_client::StatsServiceClient::connect(endpoint).await?;
    let stats = client
        .query_stats(rpc::QueryStatsRequest {
            pattern: "user>>>".into(),
            reset: true,
            patterns: vec!["user>>>".into()],
            ..Default::default()
        })
        .await?
        .into_inner()
        .stat;
    Ok(stats
        .into_iter()
        .filter_map(|stat| parse_stat(&stat.name, stat.value))
        .collect())
}

pub(crate) async fn confirm_stats(config: &Config) -> Result<()> {
    let endpoint = Endpoint::from_shared(config.singbox_stats_addr.clone())?
        .connect_timeout(Duration::from_secs(1))
        .timeout(Duration::from_secs(2));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let result: Result<()> = async {
            let mut client =
                rpc::stats_service_client::StatsServiceClient::connect(endpoint.clone()).await?;
            client
                .query_stats(rpc::QueryStatsRequest {
                    pattern: "singplane-agent-health".into(),
                    patterns: vec!["singplane-agent-health".into()],
                    reset: false,
                    ..Default::default()
                })
                .await?;
            Ok(())
        }
        .await;
        if result.is_ok() || tokio::time::Instant::now() >= deadline {
            return result.context("post-activation sing-box stats check");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn render(desired: &Desired, mut base: Value) -> Result<Value> {
    let addr: std::net::SocketAddr = desired
        .stats_listen
        .parse()
        .context("stats_listen must be a loopback socket address")?;
    ensure!(addr.ip().is_loopback(), "stats_listen must be loopback");
    ensure!(desired.core_type == "singbox", "unsupported core type");
    ensure!(base.is_object(), "sing-box base config must be an object");
    let mut tracked = BTreeSet::new();
    let mut inbounds = Vec::with_capacity(desired.inbounds.len());
    for input in &desired.inbounds {
        let vless = match input.protocol.as_str() {
            "vless" => true,
            "hysteria2" => false,
            _ => bail!("unsupported protocol on inbound {}", input.tag),
        };
        ensure!(valid_component(&input.tag_suffix), "invalid traffic suffix");
        let mut users = Vec::with_capacity(input.users.len());
        for user in &input.users {
            ensure!(valid_component(&user.uid), "invalid user identifier");
            let name = format!("{}#{}", user.uid, input.tag_suffix);
            let credential = if vless {
                ensure!(!user.uuid.is_empty(), "missing VLESS UUID on {}", input.tag);
                json!({"name":name,"uuid":user.uuid,"flow":input.flow})
            } else {
                ensure!(
                    !user.password.is_empty(),
                    "missing Hysteria 2 password on {}",
                    input.tag
                );
                json!({"name":name,"password":user.password})
            };
            users.push(credential);
            tracked.insert(name);
        }
        let mut tls = json!({"enabled":true,"server_name":input.tls_sni});
        if vless && !input.reality_private_key.is_empty() {
            tls["reality"] = json!({
                "enabled":true, "private_key":input.reality_private_key, "short_id":[input.reality_short_id],
                "handshake":{"server":input.reality_handshake_server,"server_port":input.reality_handshake_port}
            });
        } else if !input.tls_cert_pem.is_empty() || !input.tls_key_pem.is_empty() {
            ensure!(
                !input.tls_cert_pem.is_empty() && !input.tls_key_pem.is_empty(),
                "incomplete TLS key pair on {}",
                input.tag
            );
            tls["certificate"] = json!(input.tls_cert_pem);
            tls["key"] = json!(input.tls_key_pem);
        }
        if !input.tls_alpn.is_empty() {
            tls["alpn"] = json!(input.tls_alpn);
        } else if !vless {
            tls["alpn"] = json!(["h3"]);
        }
        let mut inbound = json!({
            "type":input.protocol,"tag":input.tag,"listen":input.listen,"listen_port":input.listen_port,
            "users":users,"tls":tls
        });
        if !vless {
            if !input.hy2_obfs.is_empty() {
                inbound["obfs"] = json!({"type":input.hy2_obfs,"password":input.hy2_obfs_password});
            }
            if input.hy2_up_mbps > 0 {
                inbound["up_mbps"] = json!(input.hy2_up_mbps);
            }
            if input.hy2_down_mbps > 0 {
                inbound["down_mbps"] = json!(input.hy2_down_mbps);
            }
        }
        inbounds.push(inbound);
    }
    let obj = base.as_object_mut().unwrap();
    obj.insert("inbounds".into(), inbounds.into());
    obj.insert(
        "log".into(),
        json!({"level":desired.log_level,"timestamp":true}),
    );
    obj.entry("outbounds")
        .or_insert_with(|| json!([{"type":"direct","tag":"direct"}]));
    let route = obj
        .entry("route")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("base route must be an object")?;
    route.entry("final").or_insert_with(|| json!("direct"));
    let experimental = obj
        .entry("experimental")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("base experimental must be an object")?;
    experimental.insert(
        "v2ray_api".into(),
        json!({"listen":desired.stats_listen,"stats":{"enabled":true,"users":tracked}}),
    );
    Ok(base)
}

// Drain both pipes even for verbose config errors, keeping only their diagnostic prefixes.
async fn output_prefix(mut pipe: impl AsyncRead + Unpin) -> std::io::Result<Vec<u8>> {
    let mut saved = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = pipe.read(&mut buf).await?;
        if n == 0 {
            return Ok(saved);
        }
        saved.extend_from_slice(&buf[..n.min(8192 - saved.len())]);
    }
}

pub(crate) async fn run(mut command: Command, label: &str) -> Result<Vec<u8>> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("execute {label}"))?;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let (status, stdout, stderr) = timeout(Duration::from_secs(45), async {
        tokio::try_join!(child.wait(), output_prefix(stdout), output_prefix(stderr))
    })
    .await
    .with_context(|| format!("{label} timed out"))?
    .with_context(|| format!("execute {label}"))?;
    if !status.success() {
        let detail = if stderr.is_empty() { &stdout } else { &stderr };
        let detail = String::from_utf8_lossy(detail);
        bail!(
            "{label} exited with {}: {}",
            status,
            detail.trim().chars().take(1000).collect::<String>()
        );
    }
    Ok(stdout)
}

fn command(name: &str, args: &[&str]) -> Command {
    let mut cmd = Command::new(name);
    cmd.args(args);
    cmd
}

pub(crate) fn core_pids(config: &Config, match_name: bool) -> Result<Vec<u32>> {
    // Use executable identity where possible, including renamed/deleted executables.
    let executable =
        fs::canonicalize(&config.singbox_bin).unwrap_or_else(|_| config.singbox_bin.clone());
    let mut deleted = executable.as_os_str().to_owned();
    deleted.push(" (deleted)");
    let mut matches = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|v| v.parse::<u32>().ok())
        else {
            continue;
        };
        let dir = entry.path();
        let same_exe = fs::read_link(dir.join("exe"))
            .is_ok_and(|p| p == executable || p.as_os_str() == deleted);
        if same_exe
            || (match_name
                && fs::read_to_string(dir.join("comm")).is_ok_and(|s| s.trim_end() == "sing-box"))
        {
            matches.push(pid);
        }
    }
    Ok(matches)
}

fn can_bootstrap(config: &Config) -> bool {
    if core_pids(config, true).is_ok_and(|pids| pids.is_empty()) {
        return true;
    }
    // An existing core without an enabled stats service has no counters to drain.
    fs::read(&config.singbox_config_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .filter(Value::is_object)
        .is_some_and(|old| {
            old.pointer("/experimental/v2ray_api/stats/enabled") != Some(&Value::Bool(true))
        })
}

fn configured_command(spec: &CommandSpec) -> Result<Command> {
    Ok(match spec {
        CommandSpec::Shell(script) if !script.trim().is_empty() => {
            command("/bin/sh", &["-c", script])
        }
        CommandSpec::Args(argv) if !argv.is_empty() => {
            let mut cmd = Command::new(&argv[0]);
            cmd.args(&argv[1..]);
            cmd
        }
        _ => bail!("service command is empty"),
    })
}

pub(crate) async fn stop(config: &Config) -> Result<()> {
    let cmd = match &config.stop_command {
        Some(spec) => configured_command(spec)?,
        None if Path::new("/sbin/rc-service").exists() => {
            command("/sbin/rc-service", &["sing-box", "stop"])
        }
        None => command("systemctl", &["stop", "sing-box"]),
    };
    run(cmd, "stop sing-box during rollback").await?;
    ensure!(
        core_pids(config, false)?.is_empty(),
        "sing-box still running after rollback stop"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) async fn confirm_running_binary(config: &Config) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let pid = if Path::new("/sbin/rc-service").exists() {
        let pids = core_pids(config, true)?;
        ensure!(
            pids.len() == 1,
            "could not identify activated sing-box process"
        );
        pids[0]
    } else {
        let output = run(
            command(
                "systemctl",
                &["show", "-p", "MainPID", "--value", "sing-box"],
            ),
            "get sing-box service PID",
        )
        .await?;
        std::str::from_utf8(&output)?.trim().parse::<u32>()?
    };
    let running = fs::metadata(format!("/proc/{pid}/exe"))?;
    let installed = fs::metadata(&config.singbox_bin)?;
    ensure!(
        (running.dev(), running.ino()) == (installed.dev(), installed.ino()),
        "running service did not activate installed sing-box binary"
    );
    Ok(())
}

pub(crate) async fn reload(config: &Config, mode: &ReloadMode) -> Result<()> {
    let cmd = match &config.reload_command {
        Some(spec) => configured_command(spec)?,
        None => match mode {
            ReloadMode::Restart if Path::new("/sbin/rc-service").exists() => {
                command("/sbin/rc-service", &["sing-box", "restart"])
            }
            ReloadMode::Restart => command("systemctl", &["restart", "sing-box"]),
            ReloadMode::Sighup => {
                let pids = core_pids(config, true)?;
                ensure!(
                    pids.len() == 1,
                    "SIGHUP needs exactly one running sing-box process"
                );
                command("kill", &["-HUP", &pids[0].to_string()])
            }
        },
    };
    run(cmd, "reload sing-box").await?;
    if config.reload_command.is_none() && matches!(mode, ReloadMode::Restart) {
        let status = if Path::new("/sbin/rc-service").exists() {
            command("/sbin/rc-service", &["sing-box", "status"])
        } else {
            command("systemctl", &["is-active", "--quiet", "sing-box"])
        };
        run(status, "check sing-box service after activation").await?;
    }
    Ok(())
}

pub(crate) async fn flush_before_change(
    config: &Config,
    store: &mut Store,
    withdrawal: bool,
) -> Result<()> {
    store.flush()?;
    match collect(config).await {
        Ok(delta) => store.merge(delta),
        Err(error) if withdrawal => {
            let gap = format!("accounting gap: traffic counters unavailable during credential withdrawal: {error:#}");
            eprintln!("singplane-agent: {gap}");
            store.set_text("last_error", &gap)
        }
        Err(error)
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused)
            }) && can_bootstrap(config) =>
        {
            Ok(())
        }
        Err(error) => Err(anyhow!(
            "flush sing-box traffic before replacement: {error:#}"
        )),
    }
}

pub fn load_base(config: &Config) -> Result<(Value, String)> {
    let Some(path) = &config.base_config_path else {
        return Ok((json!({}), String::new()));
    };
    let bytes = fs::read(path).with_context(|| format!("read base config {}", path.display()))?;
    let base: Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse base config {}", path.display()))?;
    ensure!(base.is_object(), "sing-box base config must be an object");
    Ok((
        base,
        format!("{:x}", base16ct::HexDisplay(&Sha256::digest(bytes))),
    ))
}

pub const UNAVAILABLE_BASE: &str = "unavailable-during-withdrawal";

pub fn installed_matches(config: &Config, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    let path = &config.singbox_config_path;
    if !fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        return false;
    }
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut hash = Sha256::new();
    let mut buf = [0; 16384];
    loop {
        match std::io::Read::read(&mut file, &mut buf) {
            Ok(0) => return format!("{:x}", base16ct::HexDisplay(&hash.finalize())) == expected,
            Ok(n) => hash.update(&buf[..n]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct Credential<'a> {
    tag: Option<&'a str>,
    name: Option<&'a str>,
    uuid: Option<&'a str>,
    password: Option<&'a str>,
}

fn credentials(config: &Value) -> BTreeSet<Credential<'_>> {
    let mut credentials = BTreeSet::new();
    for inbound in config["inbounds"].as_array().into_iter().flatten() {
        for user in inbound["users"].as_array().into_iter().flatten() {
            credentials.insert(Credential {
                tag: inbound["tag"].as_str(),
                name: user["name"].as_str(),
                uuid: user["uuid"].as_str(),
                password: user["password"].as_str(),
            });
        }
    }
    credentials
}

fn removes_credentials(path: &Path, candidate: &Value) -> bool {
    if !fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()) {
        return false;
    }
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .is_some_and(|old| !credentials(&old).is_subset(&credentials(candidate)))
}

async fn checked_config(
    config: &Config,
    candidate: &Value,
) -> Result<(tempfile::TempPath, String)> {
    let bytes = serde_json::to_vec(candidate)?;
    let digest = format!("{:x}", base16ct::HexDisplay(&Sha256::digest(&bytes)));
    let tmp =
        tempfile::TempPath::try_from_path(write_candidate(&config.singbox_config_path, &bytes)?)?;
    let mut check = Command::new(&config.singbox_bin);
    check.arg("check").arg("-c").arg(&tmp);
    run(check, "sing-box check").await?;
    Ok((tmp, digest))
}

pub async fn apply(
    config: &Config,
    store: &mut Store,
    desired: &Desired,
    hash: &str,
) -> Result<()> {
    ensure!(!hash.is_empty(), "missing desired config hash");
    let full_withdrawal = desired.inbounds.is_empty();
    let (base, digest) = match load_base(config) {
        Err(_) if full_withdrawal => (json!({}), UNAVAILABLE_BASE.to_owned()),
        base => base?,
    };
    let path = &config.singbox_config_path;
    let has_base = base != json!({});
    let candidate = render(desired, base);
    let withdrawal = full_withdrawal
        || candidate
            .as_ref()
            .is_ok_and(|new| removes_credentials(path, new));
    flush_before_change(config, store, withdrawal).await?;
    let checked = match candidate {
        Ok(new) => checked_config(config, &new).await,
        Err(error) => Err(error),
    };
    let (tmp, config_digest) = match checked {
        Err(error) if full_withdrawal && has_base => {
            eprintln!("singplane-agent: withdrawing with minimal config after base validation failure: {error:#}");
            checked_config(config, &render(desired, json!({}))?).await?
        }
        result => result?,
    };
    // Validation may take seconds on a small node. Capture traffic during the check too.
    flush_before_change(config, store, withdrawal).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{fchown, MetadataExt, PermissionsExt};
        let file = fs::File::open(&tmp)?;
        let staged = file.metadata()?;
        let (uid, gid) = match fs::metadata(path) {
            Ok(original) => (original.uid(), original.gid()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let parent = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                let gid = fs::metadata(parent)?.gid();
                (if gid == 0 { 0 } else { staged.uid() }, gid)
            }
            Err(e) => return Err(e.into()),
        };
        if (uid, gid) != (staged.uid(), staged.gid()) {
            fchown(&file, Some(uid), Some(gid))?;
        }
        let mode = if gid == 0 { 0o600 } else { 0o640 };
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
    }
    // An interrupted replacement or failed restart must always request reconciliation.
    store.set_text("current_hash", "")?;
    let artifact = if withdrawal {
        Artifact::Withdrawal
    } else {
        Artifact::Config
    };
    artifact.install(config, store, &tmp, None).await?;
    store.set_text("current_config_sha256", &config_digest)?;
    store.set_text("current_base_sha256", &digest)?;
    store.set_text("current_hash", hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_distinguish_relay_endpoints_and_legacy_direct_names() {
        for (user, tag) in [
            ("u1#direct", "direct"),
            ("u1#jp1", "jp1"),
            ("u1#jp3", "jp3"),
            ("u1", "direct"),
        ] {
            for (name, up, down) in [("uplink", 23, 0), ("downlink", 0, 23)] {
                let row = parse_stat(&format!("user>>>{user}>>>traffic>>>{name}"), 23).unwrap();
                assert_eq!(
                    (row.uid.as_str(), row.tag_suffix.as_str(), row.up, row.down),
                    ("u1", tag, up, down)
                );
            }
        }
    }

    #[test]
    fn malformed_and_nonpositive_stats_are_ignored() {
        for name in [
            "inbound>>>u1>>>traffic>>>uplink",
            "user>>>>>>traffic>>>uplink",
            "user>>>#jp1>>>traffic>>>uplink",
            "user>>>u1#>>>traffic>>>uplink",
            "user>>>u1#jp1#a>>>traffic>>>uplink",
            "user>>>u1>>>traffic>>>other",
            "user>>>u1>>>other>>>traffic>>>uplink",
            "user>>>u1>>>traffic>>>downlink>>>extra",
            "user>>>u1#jp1",
            "u1",
            "",
        ] {
            assert!(parse_stat(name, 12).is_none(), "{name}");
        }
        for value in [-1, 0] {
            assert!(parse_stat("user>>>u1>>>traffic>>>uplink", value).is_none());
        }
    }

    fn desired(inbounds: Value) -> Desired {
        serde_json::from_value(
            json!({"core_type":"singbox","log_level":"warn","inbounds":inbounds}),
        )
        .unwrap()
    }

    fn hy2() -> Value {
        json!({
            "protocol":"hysteria2","tag":"quic","tag_suffix":"direct","listen":"::","listen_port":8443,
            "tls_sni":"node.example","tls_cert_pem":"cert\nline\n","tls_key_pem":"key\nline\n",
            "users":[{"uid":"u2","password":"example"}],"hy2_up_mbps":0,"hy2_down_mbps":0,"hy2_obfs":""
        })
    }

    #[test]
    fn credential_comparison_detects_rotations_and_allows_additions() -> Result<()> {
        let installed = tempfile::NamedTempFile::new()?;
        let original = json!({"inbounds":[
            {"tag":"tcp","users":[{"name":"alice","uuid":"uuid1"}]},
            {"tag":"quic","users":[{"name":"alice","password":"pass1"}]}
        ]});
        fs::write(installed.path(), serde_json::to_vec(&original)?)?;
        for pointer in [
            "/inbounds/0/tag",
            "/inbounds/0/users/0/name",
            "/inbounds/0/users/0/uuid",
            "/inbounds/1/users/0/password",
        ] {
            let mut changed = original.clone();
            *changed.pointer_mut(pointer).unwrap() = json!("changed");
            assert!(removes_credentials(installed.path(), &changed), "{pointer}");
        }
        let mut additive = original;
        additive["inbounds"].as_array_mut().unwrap().reverse();
        additive["inbounds"][0]["users"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"bob","password":"pass2"}));
        assert!(!removes_credentials(installed.path(), &additive));
        Ok(())
    }

    #[test]
    fn render_preserves_panel_routes_and_outbounds_across_syncs() -> Result<()> {
        let route = json!({
            "final":"direct",
            "rules":[
                {"network":"tcp","port":[443],"ip_cidr":["0.0.0.0/0","::/0"],
                 "action":"sniff","sniffer":["tls"]},
                {"network":"tcp","domain":["dash.example.com"],"port":[443],"action":"route","outbound":"direct",
                 "override_address":"127.0.0.2","override_port":18443},
                {"ip_is_private":true,"action":"reject"},
                {"action":"resolve"},
                {"ip_is_private":true,"action":"reject"},
                {"ip_cidr":["0.0.0.0/8","100.64.0.0/10","192.0.2.0/24","2001:db8::/64"],
                 "action":"reject"}
            ]
        });
        let outbounds = json!([{"type":"direct","tag":"direct","tcp_fast_open":true}]);
        let base = json!({
            "route":route,"outbounds":outbounds,
            "inbounds":[{"tag":"old"}],
            "experimental":{"v2ray_api":{"listen":"127.0.0.1:1","stats":{"users":["old"]}}}
        });

        let active = render(&desired(json!([hy2()])), base)?;
        assert_eq!(active["route"], route);
        assert_eq!(active["outbounds"], outbounds);
        assert_eq!(active["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(active["inbounds"][0]["tag"], "quic");
        assert_eq!(
            active["experimental"]["v2ray_api"],
            json!({"listen":"127.0.0.1:10085","stats":{"enabled":true,"users":["u2#direct"]}})
        );

        let paused = render(&desired(json!([])), active)?;
        assert_eq!(paused["route"], route);
        assert_eq!(paused["outbounds"], outbounds);
        assert_eq!(paused["inbounds"], json!([]));
        assert_eq!(
            paused["experimental"]["v2ray_api"]["stats"]["users"],
            json!([])
        );
        Ok(())
    }

    #[test]
    fn reality_inline_pem_and_deduplicated_user_stats_match() -> Result<()> {
        let vless = json!({
            "protocol":"vless","tag":"vision","tag_suffix":"jp1","listen":"::","listen_port":1234,
            "tls_sni":"hello.example","flow":"xtls-rprx-vision","reality_private_key":"reality-key",
            "reality_short_id":"abcd","reality_handshake_server":"hello.example","reality_handshake_port":444,
            "users":[{"uid":"u1","uuid":"uuid1"},{"uid":"u2","uuid":"uuid2"}]
        });
        let mut duplicate = hy2();
        duplicate["tag"] = json!("second");
        duplicate["listen_port"] = json!(8444);
        let config = render(
            &desired(json!([vless, hy2(), duplicate])),
            json!({
                "dns":{"servers":[]},"experimental":{"cache_file":{"enabled":true}},
                "outbounds":[{"type":"direct","tag":"egress"}],"route":{"final":"egress"}
            }),
        )?;
        let inbounds = config["inbounds"].as_array().unwrap();
        assert_eq!(
            inbounds[0]["users"][0],
            json!({"name":"u1#jp1","uuid":"uuid1","flow":"xtls-rprx-vision"})
        );
        assert_eq!(
            inbounds[0]["tls"],
            json!({"enabled":true,"server_name":"hello.example","reality":{
                "enabled":true,"private_key":"reality-key","short_id":["abcd"],"handshake":{"server":"hello.example","server_port":444}
            }})
        );
        assert_eq!(inbounds[1]["listen_port"], 8443);
        assert_eq!(
            inbounds[1]["users"][0],
            json!({"name":"u2#direct","password":"example"})
        );
        assert_eq!(
            inbounds[1]["tls"],
            json!({"enabled":true,"server_name":"node.example","certificate":"cert\nline\n","key":"key\nline\n","alpn":["h3"]})
        );
        for key in ["obfs", "up_mbps", "down_mbps"] {
            assert!(inbounds[1].get(key).is_none());
        }
        let names: BTreeSet<_> = inbounds
            .iter()
            .flat_map(|i| i["users"].as_array().unwrap())
            .map(|u| u["name"].as_str().unwrap())
            .collect();
        let api = &config["experimental"]["v2ray_api"];
        assert_eq!(api["stats"]["users"], json!(names));
        assert_eq!(api["listen"], "127.0.0.1:10085");
        assert_eq!(api["stats"]["enabled"], true);
        assert_eq!(config["route"]["final"], "egress");
        assert_eq!(config["outbounds"][0]["tag"], "egress");
        assert_eq!(config["log"], json!({"level":"warn","timestamp":true}));
        assert_eq!(config["experimental"]["cache_file"]["enabled"], true);
        assert_eq!(config["dns"]["servers"], json!([]));
        Ok(())
    }

    #[test]
    fn hysteria_options_and_vless_plain_tls() -> Result<()> {
        let mut input = hy2();
        input["hy2_up_mbps"] = json!(8);
        input["hy2_down_mbps"] = json!(10);
        input["hy2_obfs"] = json!("salamander");
        input["hy2_obfs_password"] = json!("obfs-pass");
        input["tls_alpn"] = json!(["custom"]);
        let mut tls = input.clone();
        tls["protocol"] = json!("vless");
        tls["users"] = json!([{"uid":"u2","uuid":"uuid"}]);
        let config = render(&desired(json!([input, tls])), json!({}))?;
        let quic = &config["inbounds"][0];
        assert_eq!(
            quic["obfs"],
            json!({"type":"salamander","password":"obfs-pass"})
        );
        assert_eq!(quic["up_mbps"], 8);
        assert_eq!(quic["down_mbps"], 10);
        assert_eq!(quic["tls"]["alpn"], json!(["custom"]));
        let plain = &config["inbounds"][1]["tls"];
        assert!(plain.get("reality").is_none());
        assert_eq!(plain["certificate"], "cert\nline\n");
        assert_eq!(plain["key"], "key\nline\n");
        Ok(())
    }

    #[test]
    fn paused_node_clears_stale_inbounds_and_stats() -> Result<()> {
        let config = render(
            &desired(json!([])),
            json!({"inbounds":[{}],"experimental":{"v2ray_api":{"stats":{"users":["stale"]}}}}),
        )?;
        assert_eq!(config["inbounds"], json!([]));
        assert_eq!(
            config["experimental"]["v2ray_api"]["stats"]["users"],
            json!([])
        );
        assert_eq!(
            config["outbounds"],
            json!([{"type":"direct","tag":"direct"}])
        );
        assert_eq!(config["route"], json!({"final":"direct"}));
        Ok(())
    }

    #[test]
    fn stats_listener_requires_a_numeric_loopback_socket() {
        let mut state = desired(json!([]));
        for address in [
            "0.0.0.0:10085",
            "[::]:10085",
            "10.0.0.1:80",
            "localhost:10085",
            "127.0.0.1",
        ] {
            state.stats_listen = address.into();
            assert!(render(&state, json!({}))
                .unwrap_err()
                .to_string()
                .contains("loopback"));
        }
        for address in ["127.0.0.1:10085", "127.0.0.2:80", "[::1]:10085"] {
            state.stats_listen = address.into();
            assert_eq!(
                render(&state, json!({})).unwrap()["experimental"]["v2ray_api"]["listen"],
                address
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn check_and_restart_gate_file_replacement_and_hash() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let mut store = Store::open(&dir)?;
        let bin = dir.join("sing-box");
        let path = dir.join("config.json");
        fs::write(&path, "{}")?;
        store.set_text("current_hash", "original")?;
        fs::write(&bin, "#!/bin/sh\necho invalid-candidate >&2\nexit 41\n")?;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;
        let mut config: Config = serde_json::from_value(json!({
            "panel_url":"http://localhost","node_token":"test","singbox_bin":bin,
            "singbox_config_path":path,"singbox_stats_addr":"http://127.0.0.1:0","reload_command":["/bin/false"]
        }))?;
        let desired = desired(json!([]));
        let err = apply(&config, &mut store, &desired, "new")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("invalid-candidate"));
        assert_eq!(fs::read_to_string(&path)?, "{}");
        assert_eq!(store.text("current_hash")?, "original");
        fs::write(
            &bin,
            "#!/bin/sh\ntest \"$1\" = check && test \"$2\" = -c && test -s \"$3\"\n",
        )?;
        assert!(apply(&config, &mut store, &desired, "new").await.is_err());
        assert_eq!(store.text("current_hash")?, "");
        // Simulate a stopped legacy core without relying on the host's process list.
        assert_eq!(fs::read_to_string(&path)?, "{}");
        assert_eq!(
            fs::metadata(dir.join("config-activation.backup"))?
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        config.singbox_stats_addr = crate::ota::tests::mock_stats().await?;
        config.reload_command = Some(CommandSpec::Args(vec!["/bin/true".into()]));
        apply(&config, &mut store, &desired, "new").await?;
        assert_eq!(store.text("current_hash")?, "new");
        drop(store);
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
