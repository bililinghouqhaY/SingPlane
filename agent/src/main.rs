mod activation;
mod activity;
mod agent_ota;
mod client;
mod config;
mod ota;
mod probe;
mod singbox;
mod storage;
mod store;

use activity::ActivityTracker;
use agent_ota::AgentUpdater;
use anyhow::{Context, Result};
use client::Panel;
use config::Config;
use ota::Core;
use probe::ProbeScheduler;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use storage::Store;

enum CycleOutcome {
    Continue,
    RestartAgent(PathBuf),
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
async fn cycle(config: &Config, panel: &Panel, store: &mut Store, core: &mut Core) -> Result<()> {
    let mut agent_updater = AgentUpdater::new();
    let mut probes = ProbeScheduler::new(false, 21600, 6);
    let mut activity = ActivityTracker::load(store);
    let mut probe_requested_at = 0;
    let mut policy_synced = true;
    let _ = cycle_with(
        config,
        panel,
        store,
        core,
        &mut agent_updater,
        &mut probes,
        &mut activity,
        &mut probe_requested_at,
        &mut policy_synced,
    )
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cycle_with(
    config: &Config,
    panel: &Panel,
    store: &mut Store,
    core: &mut Core,
    agent_updater: &mut AgentUpdater,
    probes: &mut ProbeScheduler,
    activity: &mut ActivityTracker,
    probe_requested_at: &mut i64,
    policy_synced: &mut bool,
) -> Result<CycleOutcome> {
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
    let sockets = client::tcp_udp_conns();
    let config_recovery = activation::Artifact::Config.recover(config, store).await;
    let core_recovery = activation::Artifact::Binary.recover(config, store).await;
    activity.set_path(singbox::installed_log_path(config));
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
        let activity_warning = store.text("activity_warning")?;
        let errors = [
            last_error.as_str(),
            activity_warning.as_str(),
            poll_error.as_str(),
            &base_error,
            &recovery_errors,
        ]
        .into_iter()
        .filter(|e| !e.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
        core.refresh(&config.singbox_bin).await;
        let now = unix_now();
        // Wait for at least one sync so panel probe_config (enabled/interval) is honored on boot.
        if *policy_synced && probes.should_run(now, *probe_requested_at) {
            probes.run_all(now, *probe_requested_at).await;
        }
        let pending_probes = probes.take_pending();
        let pending_activity = activity.poll(now);
        activity.checkpoint(store);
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
                &pending_probes,
                &pending_activity,
                sockets,
            )
            .await;
        let (response, traffic_deferred) = match reply {
            Ok(response) => {
                let id = batch.0.to_owned();
                store.acknowledge(&id, response.report_acknowledged)?;
                if !pending_probes.is_empty() {
                    let _ = store.set_text("probe_last_run_at", &probes.last_run_at.to_string());
                    let _ = store.set_text(
                        "probe_last_req_at",
                        &probes.last_handled_request.to_string(),
                    );
                }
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
                probes.restore_pending(pending_probes);
                activity.restore_pending(pending_activity);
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
                        &[],
                        &[],
                        sockets,
                    )
                    .await?;
                // Only quarantine after the same control request succeeds without traffic.
                store.quarantine(&rejected, &e.to_string())?;
                (response, true)
            }
            Err(e) => {
                probes.restore_pending(pending_probes);
                activity.restore_pending(pending_activity);
                return Err(e);
            }
        };
        *policy_synced = true;
        if response.probe_requested_at > *probe_requested_at {
            *probe_requested_at = response.probe_requested_at;
        }
        if let Some(ref cfg) = response.probe_config {
            probes.apply_config(cfg);
        }
        if let Some(desired) = &response.desired_state {
            activity.set_policy(desired.security_policy.track_active_ips);
            activity.checkpoint(store);
        }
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
        // Apply desired state (including credential revocations) BEFORE downloading an agent OTA.
        if response.need_sync && response.config_hash != hash.trim() && applied < 4 {
            let result = async {
                let desired = response
                    .desired_state
                    .context("panel omitted desired_state")?;
                singbox::apply(config, store, &desired, &response.config_hash).await
            }
            .await;
            match result {
                Ok(start) => activity.activate(start),
                Err(error) => {
                    store.set_text("last_error", &format!("{error:#}"))?;
                    return Err(error);
                }
            }
            activity.checkpoint(store);
            applied += 1;
            poll_error.clear();
            if traffic_deferred {
                return Ok(CycleOutcome::Continue);
            }
            // Report the pre-restart tail immediately, even if it was empty.
            continue;
        }
        if let Some(agent_update) = response.agent_update.as_ref() {
            // Capture the pre-swap executable path before Linux rename unlinks /proc/self/exe.
            if let Ok(exe) = std::env::current_exe() {
                match agent_updater
                    .reconcile(config, panel, store, Some(agent_update), &exe)
                    .await
                {
                    Ok(true) => return Ok(CycleOutcome::RestartAgent(exe)),
                    Ok(false) => (),
                    Err(e) => {
                        eprintln!("singplane-agent self-OTA failed: {e:#}");
                        let _ = store.set_text("last_error", &format!("agent OTA: {e:#}"));
                    }
                }
            }
        }
        if !store.has_traffic() || traffic_deferred {
            return Ok(CycleOutcome::Continue);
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
    let mut agent_updater = AgentUpdater::new();
    let mut probes = ProbeScheduler::new(
        config.probe_enabled,
        config.probe_interval_secs.max(300),
        config.probe_timeout_secs,
    );
    let mut activity = ActivityTracker::load(&store);
    if let Ok(v) = store.text("probe_last_run_at") {
        if let Ok(ts) = v.trim().parse::<i64>() {
            probes.last_run_at = ts;
        }
    }
    if let Ok(v) = store.text("probe_last_req_at") {
        if let Ok(ts) = v.trim().parse::<i64>() {
            probes.last_handled_request = ts;
        }
    }
    let mut probe_requested_at: i64 = probes.last_handled_request;
    let mut policy_synced = false;
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    loop {
        // Finish a destructive read and its durable write before honoring shutdown.
        match cycle_with(
            &config,
            &panel,
            &mut store,
            &mut core,
            &mut agent_updater,
            &mut probes,
            &mut activity,
            &mut probe_requested_at,
            &mut policy_synced,
        )
        .await
        {
            Ok(CycleOutcome::Continue) => (),
            Ok(CycleOutcome::RestartAgent(exe)) => {
                store.flush()?;
                #[cfg(unix)]
                {
                    use std::os::unix::process::CommandExt;
                    let err = std::process::Command::new(&exe)
                        .args(std::env::args_os().skip(1))
                        .exec();
                    anyhow::bail!(
                        "singplane-agent exec restart {} failed: {err}",
                        exe.display()
                    );
                }
                #[cfg(not(unix))]
                {
                    let _ = exe;
                    anyhow::bail!(
                        "singplane-agent updated; exiting nonzero for supervisor restart"
                    );
                }
            }
            Err(error) => {
                eprintln!("singplane-agent: {error:#}");
            }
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
