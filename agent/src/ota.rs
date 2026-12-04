use crate::{
    activation::Artifact,
    client::{release_arch, Panel},
    config::Config,
    singbox::{flush_before_change, run},
    storage::Store,
};
use anyhow::{ensure, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine,
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    path::Path,
    time::{Duration, Instant},
};
use tempfile::TempPath;
use tokio::process::Command;

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests;

const MAX_CORE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Deserialize)]
pub struct CoreUpdate {
    #[serde(default)]
    version: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    sha256: String,
    #[serde(default, deserialize_with = "optional_signature")]
    signature: Option<String>,
}

// A malformed OTA field must not discard the traffic acknowledgement or desired state.
fn optional_signature<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(value) => Some(value),
        _ => None,
    })
}

fn parse_singbox_version(stdout: &str) -> Option<&str> {
    let version = stdout
        .lines()
        .next()?
        .trim()
        .strip_prefix("sing-box version ")?;
    let version = version.trim().trim_start_matches('v');
    semver::Version::parse(version).ok()?;
    Some(version)
}

async fn version_output(path: &Path) -> Result<String> {
    let mut cmd = Command::new(path);
    cmd.arg("version");
    Ok(String::from_utf8(run(cmd, "sing-box version").await?)?)
}

pub(crate) async fn installed_version(path: &Path) -> Result<String> {
    parse_singbox_version(&version_output(path).await?)
        .map(str::to_owned)
        .context("could not verify installed sing-box version")
}

fn decode_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    let mut bytes = [0; N];
    if s.len() == N * 2 && base16ct::mixed::decode(s, &mut bytes).is_ok() {
        return Some(bytes);
    }
    STANDARD
        .decode(s)
        .or_else(|_| STANDARD_NO_PAD.decode(s))
        .ok()?
        .try_into()
        .ok()
}

impl CoreUpdate {
    fn verify_signature(&self, config: &Config) -> Result<()> {
        let public = config
            .ota_public_key
            .as_deref()
            .filter(|key| !key.is_empty())
            .context("refusing unsigned OTA: ota_public_key not configured")?;
        let key = decode_fixed(public)
            .and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok())
            .context("OTA signature verification failed: invalid public key")?;
        let signature = self
            .signature
            .as_deref()
            .and_then(decode_fixed)
            .context("OTA signature verification failed: missing or malformed signature")?;
        let message = format!(
            "singplane-ota-v1\n{}\n{}\n{}\n",
            release_arch(),
            self.version,
            self.sha256
        );
        key.verify_strict(message.as_bytes(), &Signature::from_bytes(&signature))
            .map_err(|_| anyhow::anyhow!("OTA signature verification failed"))
    }

    async fn check_target(&self, path: &Path) -> Result<()> {
        let expected = self.version.trim_start_matches('v');
        let target =
            semver::Version::parse(expected).context("invalid offered sing-box version")?;
        match std::fs::symlink_metadata(path) {
            Ok(meta) => ensure!(
                meta.is_file(),
                "refusing OTA over a symlink or non-regular destination"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let local = installed_version(path)
            .await
            .context("could not verify installed sing-box version")?;
        let local = semver::Version::parse(&local)?;
        ensure!(
            !target.cmp_precedence(&local).is_lt(),
            "refusing core downgrade from {local} to {target}"
        );
        Ok(())
    }

    async fn stage(&self, panel: &Panel, config: &Config) -> Result<TempPath> {
        self.verify_signature(config)?;
        self.check_target(&config.singbox_bin).await?;
        let expected = self.version.trim_start_matches('v');
        let mut digest = [0u8; 32];
        let expected_digest = base16ct::mixed::decode(&self.sha256, &mut digest)
            .ok()
            .filter(|s| s.len() == 32)
            .context("invalid core SHA-256 (expected 64 hexadecimal characters)")?;
        let mut response = panel.download(&self.url).await?;
        ensure!(
            response.content_length().unwrap_or(0) <= MAX_CORE_BYTES as u64,
            "core download exceeds 64 MiB"
        );
        let dir = config
            .singbox_bin
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        // NamedTempFile uses create_new(true), mode 0600, and unlinks on error.
        let mut file = tempfile::Builder::new()
            .prefix(".sing-box.ota.")
            .suffix(&uuid::Uuid::new_v4().to_string())
            .rand_bytes(0)
            .tempfile_in(dir)
            .context("create sing-box candidate")?;
        let mut hash = Sha256::new();
        let mut remaining = MAX_CORE_BYTES;
        while let Some(chunk) = response.chunk().await.context("read core download")? {
            ensure!(chunk.len() <= remaining, "core download exceeds 64 MiB");
            remaining -= chunk.len();
            file.write_all(&chunk).context("write sing-box candidate")?;
            hash.update(&chunk);
        }
        ensure!(
            hash.finalize().as_slice() == expected_digest,
            "core SHA-256 mismatch"
        );
        #[cfg(unix)]
        {
            use std::{fs::Permissions, os::unix::fs::PermissionsExt};
            file.as_file()
                .set_permissions(Permissions::from_mode(0o755))?;
        }
        file.as_file().sync_all()?;
        // Close the writable descriptor before Linux attempts to execute the inode.
        let path = file.into_temp_path();
        let output = version_output(&path).await?;
        ensure!(
            parse_singbox_version(&output) == Some(expected),
            "candidate version does not match {expected}"
        );
        ensure!(
            output
                .split(|ch: char| ch == ',' || ch.is_ascii_whitespace())
                .any(|tag| tag == "with_v2ray_api"),
            "candidate missing with_v2ray_api"
        );
        if config.singbox_config_path.try_exists()? {
            let mut cmd = Command::new(&path);
            cmd.arg("check").arg("-c").arg(&config.singbox_config_path);
            run(cmd, "sing-box OTA config check").await?;
        }
        Ok(path)
    }
}

struct Failure {
    version: String,
    sha256: String,
    signature: Option<String>,
    local_version: String,
    at: Instant,
    error: String,
}

pub struct Core {
    pub local_version: String,
    failed: Option<Failure>,
    #[cfg(unix)]
    identity: Option<(u64, u64, i64, i64, u64)>,
}

impl Core {
    pub async fn new(bin: &Path) -> Self {
        let mut core = Self {
            local_version: String::new(),
            failed: None,
            #[cfg(unix)]
            identity: None,
        };
        core.refresh(bin).await;
        core
    }

    pub async fn refresh(&mut self, bin: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let identity = std::fs::metadata(bin)
                .ok()
                .map(|m| (m.dev(), m.ino(), m.mtime(), m.mtime_nsec(), m.len()));
            if identity.is_some() && identity == self.identity && !self.local_version.is_empty() {
                return;
            }
            self.identity = identity;
        }
        self.local_version = installed_version(bin).await.unwrap_or_default();
    }

    async fn activate(
        &mut self,
        config: &Config,
        panel: &Panel,
        store: &mut Store,
        update: &CoreUpdate,
        version: &str,
    ) -> Result<()> {
        let candidate = update.stage(panel, config).await?;
        flush_before_change(config, store, false).await?;
        update.check_target(&config.singbox_bin).await?;
        Artifact::Binary
            .install(config, store, &candidate, Some(version))
            .await?;
        self.local_version = version.to_owned();
        Ok(())
    }

    pub async fn reconcile(
        &mut self,
        config: &Config,
        panel: &Panel,
        store: &mut Store,
        offer: Option<&CoreUpdate>,
        acknowledged_error: &str,
    ) -> Result<()> {
        let legacy_pending = !store.text("core_restart_pending")?.is_empty();
        let Some(update) = offer
            .filter(|u| legacy_pending || u.version.trim_start_matches('v') != self.local_version)
        else {
            if legacy_pending {
                store.set_text("last_error", "legacy OTA activation pending: signed release or operator verification required")?;
                return Ok(());
            }
            if !acknowledged_error.is_empty() {
                store.set_text("last_error", "")?;
            }
            return Ok(());
        };
        let version = update.version.trim_start_matches('v');
        let backoff = self.failed.as_ref().is_some_and(|f| {
            f.version == version
                && f.sha256 == update.sha256
                && f.signature == update.signature
                && f.local_version == self.local_version
                && f.at.elapsed() < Duration::from_secs(600)
        });
        if !backoff {
            let result = self.activate(config, panel, store, update, version).await;
            if result.is_ok() && legacy_pending {
                store.set_text("core_restart_pending", "")?;
            }
            self.failed = result.err().map(|e| Failure {
                version: version.to_owned(),
                sha256: update.sha256.to_owned(),
                signature: update.signature.clone(),
                local_version: self.local_version.clone(),
                at: Instant::now(),
                error: format!("sing-box OTA {version}: {e:#}"),
            });
        }
        let error = self.failed.as_ref().map_or("", |failure| &failure.error);
        if error != acknowledged_error {
            store.set_text("last_error", error)?;
        }
        Ok(())
    }
}
