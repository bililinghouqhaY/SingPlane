use crate::{
    client::{release_arch, Panel},
    config::Config,
    singbox::run,
    storage::Store,
};
use anyhow::{ensure, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine,
};
use ed25519_dalek::{Signature, VerifyingKey};
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::process::Command;

const MAX_AGENT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct AgentUpdate {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default, deserialize_with = "optional_signature")]
    pub signature: Option<String>,
}

fn optional_signature<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(value) => Some(value),
        _ => None,
    })
}

fn decode_fixed<const N: usize>(value: &str) -> Option<[u8; N]> {
    let mut bytes = [0; N];
    if value.len() == 2 * N && base16ct::mixed::decode(value, &mut bytes).is_ok() {
        return Some(bytes);
    }
    STANDARD
        .decode(value)
        .or_else(|_| STANDARD_NO_PAD.decode(value))
        .ok()?
        .try_into()
        .ok()
}

fn parse_digest(value: &str) -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    ensure!(
        value.len() == 64 && base16ct::mixed::decode(value, &mut bytes).is_ok(),
        "invalid agent SHA-256"
    );
    Ok(bytes)
}

pub fn check_semver_upgrade(current: &str, target: &str) -> Result<bool> {
    let parse = |s: &str| Version::parse(s.strip_prefix('v').unwrap_or(s));
    let current = parse(current).context("invalid current agent version")?;
    let target = parse(target).context("invalid offered agent version")?;
    let order = target.cmp_precedence(&current);
    ensure!(
        !order.is_lt(),
        "refusing agent downgrade from {current} to {target}"
    );
    Ok(order.is_gt())
}

pub async fn probe_binary_version(path: &Path) -> Result<String> {
    let mut cmd = Command::new(path);
    cmd.arg("--version");
    // run bounds both subprocess lifetime and captured output.
    let stdout = run(cmd, "singplane-agent --version").await?;
    let output = std::str::from_utf8(&stdout)?.trim_end_matches(['\r', '\n']);
    let version = output
        .strip_prefix("singplane-agent ")
        .context("unexpected agent version output")?;
    Version::parse(version).context("invalid singplane-agent version output")?;
    Ok(version.to_owned())
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub async fn stage_and_swap(
    target_exe: &Path,
    staged_bytes_path: &Path,
    expected_version: &str,
    expected_sha256: &str,
) -> Result<PathBuf> {
    let expected_version = expected_version
        .strip_prefix('v')
        .unwrap_or(expected_version);
    Version::parse(expected_version)?;
    let expected_digest = parse_digest(expected_sha256)?;
    ensure!(
        target_exe
            .file_name()
            .is_some_and(|name| name != "sing-box"),
        "invalid agent destination"
    );
    let original = fs::symlink_metadata(target_exe)?;
    ensure!(
        original.is_file(),
        "refusing symlink or non-regular agent destination"
    );
    let staged = fs::symlink_metadata(staged_bytes_path)?;
    ensure!(
        staged.is_file() && staged.len() <= MAX_AGENT_BYTES,
        "invalid staged agent file"
    );
    let dir = parent(target_exe);
    ensure!(
        fs::canonicalize(parent(staged_bytes_path))? == fs::canonicalize(dir)?,
        "stage the agent in its installation directory"
    );
    let mut backup_name = target_exe.as_os_str().to_owned();
    backup_name.push(".bak");
    let backup_path = PathBuf::from(backup_name);
    ensure!(
        staged_bytes_path.file_name() != backup_path.file_name()
            && staged_bytes_path.file_name() != target_exe.file_name(),
        "staged agent aliases installation or backup"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(staged.nlink() == 1, "refusing hard-linked staged agent");
    }
    let mut candidate = File::open(staged_bytes_path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let count = candidate.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    ensure!(
        hash.finalize().as_slice() == expected_digest,
        "agent SHA-256 mismatch"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        candidate.set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    candidate.sync_all()?;
    ensure!(
        probe_binary_version(staged_bytes_path).await? == expected_version,
        "candidate version does not match {expected_version}"
    );
    // Copy into a fresh inode before publishing the backup, even if .bak already exists.
    let mut backup = tempfile::NamedTempFile::new_in(dir)?;
    io::copy(&mut File::open(target_exe)?, backup.as_file_mut())?;
    backup.as_file().set_permissions(original.permissions())?;
    backup.as_file().sync_all()?;
    backup.persist(&backup_path)?;
    #[cfg(unix)]
    let directory = File::open(dir)?;
    #[cfg(unix)]
    directory.sync_all()?;
    fs::rename(staged_bytes_path, target_exe).context("replace singplane-agent")?;
    #[cfg(unix)]
    if let Err(e) = directory.sync_all() {
        // The swap is already visible. The caller must still restart the agent.
        eprintln!(
            "singplane-agent was replaced, but syncing its installation directory failed: {e}"
        );
    }
    Ok(backup_path)
}

#[derive(Default)]
pub struct AgentUpdater {
    attempted: Option<(AgentUpdate, Instant)>,
}

impl AgentUpdater {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn verify_signature(&self, update: &AgentUpdate, config: &Config) -> Result<()> {
        let public = config
            .ota_public_key
            .as_deref()
            .filter(|s| !s.is_empty())
            .context("ota_public_key not configured")?;
        let key = decode_fixed(public)
            .and_then(|b| VerifyingKey::from_bytes(&b).ok())
            .context("invalid OTA public key")?;
        let signature = update
            .signature
            .as_deref()
            .and_then(decode_fixed)
            .context("missing or malformed agent signature")?;
        let message = format!(
            "singplane-agent-ota-v1\n{}\n{}\n{}\n",
            release_arch(),
            update.version,
            update.sha256
        );
        key.verify_strict(message.as_bytes(), &Signature::from_bytes(&signature))
            .map_err(|_| anyhow::anyhow!("agent signature verification failed"))
    }

    pub async fn reconcile(
        &mut self,
        config: &Config,
        panel: &Panel,
        store: &mut Store,
        update: Option<&AgentUpdate>,
        current_exe: &Path,
    ) -> Result<bool> {
        let Some(update) = update else {
            return Ok(false);
        };
        if self.attempted.as_ref().is_some_and(|(previous, time)| {
            previous == update && time.elapsed() < Duration::from_secs(600)
        }) {
            return Ok(false);
        }
        self.attempted = Some((update.clone(), Instant::now()));
        if !check_semver_upgrade(env!("CARGO_PKG_VERSION"), &update.version)? {
            return Ok(false);
        }
        self.verify_signature(update, config)?;
        parse_digest(&update.sha256)?;
        ensure!(
            fs::symlink_metadata(current_exe)?.is_file(),
            "invalid agent destination"
        );
        if let Ok(core_path) = fs::canonicalize(&config.singbox_bin) {
            ensure!(
                fs::canonicalize(current_exe)? != core_path,
                "agent destination is the configured core"
            );
        }
        let mut response = panel
            .download(&update.url)
            .await
            .context("download singplane-agent")?;
        ensure!(
            response.content_length().unwrap_or(0) <= MAX_AGENT_BYTES,
            "agent download exceeds 64 MiB"
        );
        let mut file = tempfile::Builder::new()
            .prefix(".singplane-agent.ota.")
            .tempfile_in(parent(current_exe))?;
        let mut remaining = MAX_AGENT_BYTES;
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                chunk.len() as u64 <= remaining,
                "agent download exceeds 64 MiB"
            );
            remaining -= chunk.len() as u64;
            file.write_all(&chunk)?;
        }
        // Close the writable handle before probing the binary on Linux.
        let path = file.into_temp_path();
        store.flush()?;
        stage_and_swap(current_exe, &path, &update.version, &update.sha256).await?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    fn config() -> Config {
        serde_json::from_value(json!({
            "panel_url": "http://127.0.0.1",
            "node_token": "test",
            "ota_public_key": STANDARD.encode(SigningKey::from_bytes(&[5;32]).verifying_key().to_bytes())
        })).unwrap()
    }

    fn sign(update: &AgentUpdate, prefix: &str) -> String {
        let message = format!(
            "{prefix}\n{}\n{}\n{}\n",
            release_arch(),
            update.version,
            update.sha256
        );
        STANDARD.encode(
            SigningKey::from_bytes(&[5; 32])
                .sign(message.as_bytes())
                .to_bytes(),
        )
    }

    fn offer(bytes: &[u8]) -> AgentUpdate {
        let mut update = AgentUpdate {
            version: "9.0.0".into(),
            url: String::new(),
            sha256: format!("{:x}", base16ct::HexDisplay(&Sha256::digest(bytes))),
            signature: None,
        };
        update.signature = Some(sign(&update, "singplane-agent-ota-v1"));
        update
    }

    #[test]
    fn authenticates_only_agent_manifests() {
        let updater = AgentUpdater::new();
        let mut cfg = config();
        let mut update = offer(b"agent");
        assert!(updater.verify_signature(&update, &cfg).is_ok());
        for key in [
            None,
            Some(String::new()),
            Some("invalid".into()),
            Some("ab".repeat(31)),
        ] {
            cfg.ota_public_key = key;
            assert!(updater.verify_signature(&update, &cfg).is_err());
        }
        let cfg = config();
        for sig in [
            Some(sign(&update, "singplane-ota-v1")),
            None,
            Some("".into()),
            Some("bad".into()),
            Some("ff".repeat(64)),
        ] {
            update.signature = sig;
            assert!(updater.verify_signature(&update, &cfg).is_err());
        }
        update.signature = Some(sign(&update, "singplane-agent-ota-v1"));
        update.sha256 = "00".repeat(32);
        assert!(updater.verify_signature(&update, &cfg).is_err());
        let malformed: AgentUpdate = serde_json::from_value(json!({"signature":17})).unwrap();
        assert!(malformed.signature.is_none());
    }

    #[test]
    fn compares_semantic_version_precedence() {
        assert!(check_semver_upgrade("v1.9.0", "1.10.0-rc.1").unwrap());
        assert!(check_semver_upgrade("1.2.0-rc.1", "1.2.0").unwrap());
        assert!(!check_semver_upgrade("1.2.0", "v1.2.0").unwrap());
        assert!(!check_semver_upgrade("1.2.0+1", "1.2.0+2").unwrap());
        assert!(check_semver_upgrade("1.2.0", "1.1.99").is_err());
        assert!(check_semver_upgrade("1.2.0", "1.2.0-beta").is_err());
        assert!(check_semver_upgrade("invalid", "1.2.0").is_err());
        assert!(check_semver_upgrade("1.2.0", "01.2.0").is_err());
    }

    #[cfg(target_os = "linux")]
    fn binary(output: &str) -> String {
        format!("#!/bin/sh\n[ \"$1\" = --version ] || exit 2\nprintf '%s\\n' '{output}'\n")
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn probe_and_atomic_swap_preserve_previous_executable() -> Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("singplane-agent");
        let staged = dir.path().join("staged");
        let bytes = binary("singplane-agent 9.0.0");
        fs::write(&target, b"old agent")?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o751))?;
        let old = File::open(&target)?;
        fs::write(&staged, &bytes)?;
        let candidate_inode = fs::metadata(&staged)?.ino();
        let backup =
            stage_and_swap(&target, &staged, "9.0.0", &offer(bytes.as_bytes()).sha256).await?;
        assert_eq!(backup, dir.path().join("singplane-agent.bak"));
        assert_eq!(fs::read(&backup)?, b"old agent");
        assert_eq!(fs::metadata(&backup)?.mode() & 0o777, 0o751);
        assert_eq!(fs::metadata(&target)?.mode() & 0o777, 0o755);
        assert_eq!(fs::metadata(&target)?.ino(), candidate_inode);
        assert_ne!(old.metadata()?.ino(), candidate_inode);
        assert_eq!(probe_binary_version(&target).await?, "9.0.0");
        assert!(!staged.exists());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn refuses_unsafe_paths_digest_and_bad_probe_without_changing_installation() -> Result<()>
    {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("singplane-agent");
        let staged = dir.path().join("stage");
        let linked = dir.path().join("linked-agent");
        let backup = dir.path().join("singplane-agent.bak");
        fs::write(&target, "original")?;
        fs::write(&backup, "previous")?;
        symlink(&target, &linked)?;
        let bytes = binary("singplane-agent 9.0.0");
        fs::write(&staged, &bytes)?;
        let hash = offer(bytes.as_bytes()).sha256;
        assert!(stage_and_swap(&linked, &staged, "9.0.0", &hash)
            .await
            .is_err());
        assert!(stage_and_swap(dir.path(), &staged, "9.0.0", &hash)
            .await
            .is_err());
        assert!(stage_and_swap(&target, &linked, "9.0.0", &hash)
            .await
            .is_err());
        assert!(stage_and_swap(&target, &staged, "9.0.0", &"aa".repeat(32))
            .await
            .is_err());
        for output in [
            "sing-box 9.0.0",
            "singplane-agent bad",
            "singplane-agent 9.0.1",
            "singplane-agent 9.0.0 extra",
        ] {
            let bytes = binary(output);
            fs::write(&staged, &bytes)?;
            assert!(
                stage_and_swap(&target, &staged, "9.0.0", &offer(bytes.as_bytes()).sha256)
                    .await
                    .is_err()
            );
            assert_eq!(fs::read(&target)?, b"original");
            assert_eq!(fs::read(&backup)?, b"previous");
        }
        assert!(fs::symlink_metadata(&linked)?.is_symlink());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn reconcile_retries_corrected_offer_and_swaps_once() -> Result<()> {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("singplane-agent");
        fs::write(&target, "installed agent")?;
        let mut cfg = config();
        cfg.singbox_bin = dir.path().join("sing-box");
        fs::write(&cfg.singbox_bin, "installed core")?;
        let socket = TcpListener::bind(("127.0.0.1", 0)).await?;
        cfg.panel_url = format!("http://{}", socket.local_addr()?).parse()?;
        let bytes = binary("singplane-agent 9.0.0");
        let mut update = offer(bytes.as_bytes());
        update.url = cfg.panel_url.join("downloads/singplane-agent")?.to_string();
        let panel = Panel::new(&cfg)?;
        let mut store = Store::open(dir.path())?;
        let mut updater = AgentUpdater::new();
        let mut wrong = update.clone();
        wrong.signature = None;
        assert!(
            !updater
                .reconcile(&cfg, &panel, &mut store, None, &target)
                .await?
        );
        assert!(updater
            .reconcile(&cfg, &panel, &mut store, Some(&wrong), &target)
            .await
            .is_err());
        assert!(
            !updater
                .reconcile(&cfg, &panel, &mut store, Some(&wrong), &target)
                .await?
        );
        let serve = tokio::spawn(async move {
            let (mut stream, _) = socket.accept().await?;
            let mut request = [0; 1024];
            stream.read(&mut request).await?;
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bytes}",
                        bytes.len()
                    )
                    .as_bytes(),
                )
                .await
        });
        assert!(
            updater
                .reconcile(&cfg, &panel, &mut store, Some(&update), &target)
                .await?
        );
        serve.await??;
        assert!(
            !updater
                .reconcile(&cfg, &panel, &mut store, Some(&update), &target)
                .await?
        );
        assert_eq!(probe_binary_version(&target).await?, "9.0.0");
        assert_eq!(fs::read(&cfg.singbox_bin)?, b"installed core");
        Ok(())
    }
}
