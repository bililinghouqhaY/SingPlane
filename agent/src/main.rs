mod activation;
mod client;
mod config;
mod ota;
mod singbox;
mod storage;

use anyhow::{Context, Result};
use client::Panel;
use config::Config;
use ota::Core;
use std::time::Duration;
use storage::Store;

async fn cycle(config: &Config, panel: &Panel, store: &mut Store, core: &mut Core) -> Result<()> {
    // First retry any failed disk write, before another destructive stats read.
    store.flush()?;
    let mut poll_error = match singbox::collect(config).await {
        Ok(delta) => {
            store.merge(delta)?;
            String::new()
        }
        Err(error) => format!("query sing-box stats: {error:#}"),
    };
    let mut applied = 0;
    let config_recovery = activation::Artifact::Config.recover(config, store).await;
    let core_recovery = activation::Artifact::Binary.recover(config, store).await;
    let recovery_errors = [&config_recovery, &core_recovery]
        .into_iter()
        .filter_map(|r| {
            r.as_ref()
                .err()
                .map(|e| format!("recover activation: {e:#}"))
        })
        .collect::<Vec<_>>()
        .join("\n");
    loop {
        let base = singbox::load_base(config);
        let base_error = base
            .as_ref()
            .err()
            .map(|e| format!("{e:#}"))
            .unwrap_or_default();
        let applied_base = store.text("current_base_sha256")?;
        let base_digest = base
            .as_ref()
            .map(|(_, sha)| sha.as_str())
            .unwrap_or(singbox::UNAVAILABLE_BASE);
        let hash = if base_digest == applied_base
            && singbox::installed_matches(config, &store.text("current_config_sha256")?)
        {
            store.text("current_hash")?
        } else {
            String::new()
        };
        let last_error = store.text("last_error")?;
        let errors = [
            last_error.as_str(),
            poll_error.as_str(),
            &base_error,
            &recovery_errors,
        ]
        .into_iter()
        .filter(|e| !e.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
        core.refresh(&config.singbox_bin).await;
        let lookup = store.legacy_report_id().map(str::to_owned);
        let batch = store.seal()?;
        let reply = panel
            .sync(
                config,
                batch,
                lookup.as_deref(),
                hash.trim(),
                &errors,
                &core.local_version,
            )
            .await;
        let (response, traffic_deferred) = match reply {
            Ok(response) => {
                let id = batch.0.to_owned();
                store.acknowledge(&id, response.report_acknowledged)?;
                (response, false)
            }
            Err(e)
                if !batch.1.is_empty()
                    && e.downcast_ref::<reqwest::Error>()
                        .and_then(reqwest::Error::status)
                        .is_some_and(|s| {
                            matches!(
                                s,
                                reqwest::StatusCode::BAD_REQUEST
                                    | reqwest::StatusCode::PAYLOAD_TOO_LARGE
                            )
                        }) =>
            {
                let rejected = batch.0.to_owned();
                let diagnostic = format!("{errors}\ntraffic report {rejected} rejected: {e:#}");
                let id = uuid::Uuid::new_v4().to_string();
                let response = panel
                    .sync(
                        config,
                        (&id, &[]),
                        None,
                        hash.trim(),
                        &diagnostic,
                        &core.local_version,
                    )
                    .await?;
                // Only quarantine after the same control request succeeds without traffic.
                store.quarantine(&rejected, &e.to_string())?;
                (response, true)
            }
            Err(e) => return Err(e),
        };
        if core_recovery.is_ok() && config_recovery.is_ok() {
            core.reconcile(
                config,
                panel,
                store,
                response.core_update.as_ref(),
                &last_error,
            )
            .await?;
        }
        if let Err(e) = &config_recovery {
            anyhow::bail!("recover config: {e:#}");
        }
        if response.need_sync && response.config_hash != hash.trim() && applied < 4 {
            let result = async {
                let desired = response
                    .desired_state
                    .context("panel omitted desired_state")?;
                singbox::apply(config, store, &desired, &response.config_hash).await
            }
            .await;
            if let Err(error) = result {
                store.set_text("last_error", &format!("{error:#}"))?;
                return Err(error);
            }
            applied += 1;
            poll_error.clear();
            // Report the pre-restart tail immediately, even if it was empty.
        } else if !store.has_traffic() {
            return Ok(());
        }
        if traffic_deferred {
            return Ok(());
        }
    }
}

fn version_requested(mut args: impl Iterator<Item = std::ffi::OsString>) -> bool {
    args.next()
        .is_some_and(|arg| arg == "--version" || arg == "-V")
        && args.next().is_none()
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    if version_requested(std::env::args_os().skip(1)) {
        println!("singplane-agent {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let config = Config::load()?;
    let mut store = Store::open(&config.state_dir)?;
    let panel = Panel::new(&config)?;
    let mut core = Core::new(&config.singbox_bin).await;
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    loop {
        // Finish a destructive read and its durable write before honoring shutdown.
        if let Err(error) = cycle(&config, &panel, &mut store, &mut core).await {
            eprintln!("singplane-agent: {error:#}");
        }
        let sleep = tokio::time::sleep(Duration::from_secs(config.sync_interval_secs));
        #[cfg(unix)]
        tokio::select! {
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            _ = sleep => (),
        }
        #[cfg(not(unix))]
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = sleep => (),
        }
    }
    store.flush()
}

#[cfg(test)]
mod tests {
    use super::version_requested;

    #[test]
    fn version_flags_must_stand_alone() {
        for (args, expected) in [
            (vec!["--version"], true),
            (vec!["-V"], true),
            (vec![], false),
            (vec!["--config", "-V"], false),
            (vec!["--version", "extra"], false),
        ] {
            assert_eq!(
                version_requested(args.into_iter().map(Into::into)),
                expected
            );
        }
    }
}
