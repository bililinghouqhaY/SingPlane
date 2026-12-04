use crate::{
    config::{Config, ReloadMode},
    ota::installed_version,
    singbox::{confirm_stats, core_pids, reload, stop},
    storage::{install_candidate, remove_if_present, sync_parent, Store},
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, ErrorKind},
    path::{Path, PathBuf},
};

#[derive(Clone, Copy)]
pub enum Artifact {
    Config,
    Withdrawal,
    Binary,
}

#[derive(Deserialize, Serialize)]
struct Journal {
    destination: PathBuf,
    previous: Option<FileIdentity>,
    #[serde(default)]
    was_running: Option<bool>,
}

#[derive(Deserialize, Serialize)]
struct FileIdentity {
    #[cfg(unix)]
    uid: u32,
    #[cfg(unix)]
    gid: u32,
    #[cfg(unix)]
    mode: u32,
}

impl Artifact {
    fn destination(self, config: &Config) -> &Path {
        match self {
            Self::Config | Self::Withdrawal => &config.singbox_config_path,
            Self::Binary => &config.singbox_bin,
        }
    }

    fn journal(self) -> &'static str {
        match self {
            Self::Config | Self::Withdrawal => "config-activation.json",
            Self::Binary => "core-activation.json",
        }
    }

    fn backup(self, store: &Store) -> PathBuf {
        store.dir.join(self.journal()).with_extension("backup")
    }

    fn prepare(self, config: &Config, store: &Store) -> Result<Journal> {
        let path = self.destination(config);
        let previous = match fs::symlink_metadata(path) {
            Ok(meta) => {
                ensure!(
                    meta.is_file(),
                    "refusing to replace non-regular file {}",
                    path.display()
                );
                let mut original = File::open(path)?;
                let mut backup = tempfile::NamedTempFile::new_in(&store.dir)?;
                io::copy(&mut original, backup.as_file_mut())?;
                backup.as_file().sync_all()?;
                let backup_path = self.backup(store);
                backup.persist(&backup_path)?;
                sync_parent(&backup_path)?;
                #[cfg(unix)]
                use std::os::unix::fs::MetadataExt;
                Some(FileIdentity {
                    #[cfg(unix)]
                    uid: meta.uid(),
                    #[cfg(unix)]
                    gid: meta.gid(),
                    #[cfg(unix)]
                    mode: meta.mode() & 0o7777,
                })
            }
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let was_running = if previous.is_none()
            || config.reload_command.is_none()
            || config.stop_command.is_some()
        {
            Some(!core_pids(config, false)?.is_empty())
        } else {
            // Older custom reload hooks own their service lifecycle.
            None
        };
        let journal = Journal {
            destination: path.to_owned(),
            previous,
            was_running,
        };
        store.set_text(self.journal(), &serde_json::to_string(&journal)?)?;
        Ok(journal)
    }

    fn finish(self, store: &Store) -> Result<()> {
        let marker = store.dir.join(self.journal());
        remove_if_present(&marker)?;
        sync_parent(&marker)?;
        remove_if_present(&self.backup(store))?;
        Ok(())
    }

    async fn restore(self, config: &Config, store: &Store, journal: Journal) -> Result<()> {
        let path = self.destination(config);
        ensure!(
            path == journal.destination,
            "activation destination changed during rollback"
        );
        match fs::symlink_metadata(path) {
            Ok(meta) => ensure!(
                meta.is_file(),
                "refusing rollback over a symlink or non-regular destination"
            ),
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        if let Some(identity) = journal.previous {
            let mut backup = File::open(self.backup(store))?;
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let mut copy = tempfile::NamedTempFile::new_in(parent)?;
            io::copy(&mut backup, copy.as_file_mut())?;
            #[cfg(unix)]
            {
                use std::os::unix::{fs::fchown, fs::PermissionsExt};
                fchown(copy.as_file(), Some(identity.uid), Some(identity.gid))?;
                copy.as_file()
                    .set_permissions(fs::Permissions::from_mode(identity.mode))?;
            }
            copy.as_file().sync_all()?;
            install_candidate(&copy.into_temp_path(), path)?;
            if journal.was_running == Some(false) {
                stop(config).await?;
            } else {
                reload(config, &ReloadMode::Restart)
                    .await
                    .context("restart restored sing-box")?;
            }
        } else {
            stop(config).await?;
            remove_if_present(path)?;
            sync_parent(path)?;
        }
        self.finish(store)
    }

    pub async fn recover(self, config: &Config, store: &Store) -> Result<()> {
        let pending = store.text(self.journal())?;
        if !pending.is_empty() {
            self.restore(config, store, serde_json::from_str(&pending)?)
                .await?;
        }
        Ok(())
    }

    pub async fn install(
        self,
        config: &Config,
        store: &Store,
        candidate: &Path,
        version: Option<&str>,
    ) -> Result<()> {
        self.recover(config, store).await?;
        let journal = self.prepare(config, store)?;
        let result: Result<()> = async {
            install_candidate(candidate, self.destination(config))?;
            let mode = match self {
                Self::Config => &config.reload_mode,
                Self::Binary | Self::Withdrawal => &ReloadMode::Restart,
            };
            reload(config, mode).await?;
            // A telemetry outage must never reactivate withdrawn credentials.
            if matches!(self, Self::Config)
                || (matches!(self, Self::Binary)
                    && fs::read(&config.singbox_config_path)
                        .ok()
                        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                        .is_some_and(|cfg| {
                            cfg.pointer("/experimental/v2ray_api/stats/enabled")
                                == Some(&serde_json::Value::Bool(true))
                        }))
            {
                confirm_stats(config).await?;
            }
            if let Some(expected) = version {
                #[cfg(target_os = "linux")]
                if config.reload_command.is_none() {
                    crate::singbox::confirm_running_binary(config).await?;
                }
                ensure!(
                    installed_version(&config.singbox_bin).await? == expected,
                    "could not confirm installed version {expected}"
                );
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            return match self.restore(config, store, journal).await {
                Ok(()) => {
                    Err(error.context("activation failed and previous file state was restored"))
                }
                Err(rollback) => {
                    Err(error.context(format!("rollback requires retry: {rollback:#}")))
                }
            };
        }
        self.finish(store)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[tokio::test]
    async fn failed_bootstrap_keeps_journal_until_candidate_process_is_stopped() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let binary = dir.path().join("bootstrap-test-core");
        let pidfile = dir.path().join("service.pid");
        let mut config: Config = serde_json::from_value(serde_json::json!({
            "panel_url":"http://localhost", "node_token":"test", "singbox_bin":binary,
            "singbox_config_path":dir.path().join("absent.json"),
            "reload_command":["sh","-c",r#""$1" 30 </dev/null >/dev/null 2>&1 & echo $! > "$2""#,"start",binary,pidfile],
            "stop_command":["false"]
        }))?;
        let store = Store::open(dir.path())?;
        let staged = dir.path().join("candidate");
        fs::copy("/bin/sleep", &staged)?;
        let err = Artifact::Binary
            .install(&config, &store, &staged, Some("1.2.3"))
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("rollback requires retry"));
        assert!(!store.text(Artifact::Binary.journal())?.is_empty());
        let pid = fs::read_to_string(&pidfile)?.trim().parse::<u32>()?;
        assert_eq!(fs::read_link(format!("/proc/{pid}/exe"))?, binary);
        config.stop_command = Some(crate::config::CommandSpec::Args(vec![
            "sh".into(),
            "-ec".into(),
            r#"kill "$1"; while test -e "/proc/$1/exe"; do sleep 0.01; done"#.into(),
            "stop".into(),
            pid.to_string(),
        ]));
        Artifact::Binary.recover(&config, &store).await?;
        assert!(!Path::new(&format!("/proc/{pid}/exe")).exists());
        assert!(!binary.exists());
        assert!(store.text(Artifact::Binary.journal())?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_rename_restores_backup_and_refuses_redirected_destination() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let binary = dir.path().join("sing-box");
        let calls = dir.path().join("restarted");
        let config: Config = serde_json::from_value(serde_json::json!({
            "panel_url":"http://localhost", "node_token":"test",
            "singbox_bin":binary, "reload_command":["touch", calls]
        }))?;
        let store = Store::open(dir.path())?;
        fs::write(&binary, b"working binary")?;
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o751))?;
        Artifact::Binary.prepare(&config, &store)?;
        let staged = dir.path().join("staged");
        fs::write(&staged, b"candidate")?;
        install_candidate(&staged, &binary)?;
        drop(store);
        let store = Store::open(dir.path())?;
        let other = dir.path().join("administrator-target");
        fs::rename(&binary, &other)?;
        symlink(&other, &binary)?;
        assert!(Artifact::Binary.recover(&config, &store).await.is_err());
        assert_eq!(fs::read(&other)?, b"candidate");
        assert!(!calls.exists());
        fs::remove_file(&binary)?;
        fs::rename(&other, &binary)?;
        Artifact::Binary.recover(&config, &store).await?;
        assert_eq!(fs::read(&binary)?, b"working binary");
        assert_eq!(fs::metadata(&binary)?.permissions().mode() & 0o7777, 0o751);
        assert!(calls.exists());
        assert!(!Artifact::Binary.backup(&store).exists());
        assert!(store.text(Artifact::Binary.journal())?.is_empty());
        Ok(())
    }
}
