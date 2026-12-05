use super::*;
use crate::{
    cycle,
    singbox::rpc::{QueryStatsRequest, QueryStatsResponse, Stat},
};
use bytes::{BufMut, Bytes, BytesMut};
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn, Request, Response};
use hyper_util::rt::TokioIo;
use prost::Message;
use serde_json::{json, Value};
use std::{
    convert::Infallible,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use tempfile::TempDir;
use tokio::net::TcpListener;

#[test]
fn parses_only_a_valid_first_version_line() {
    for (output, version) in [
        (
            "sing-box version 1.14.3\n\nTags: with_v2ray_api",
            Some("1.14.3"),
        ),
        ("sing-box version v1.15.0-rc.1\r\n", Some("1.15.0-rc.1")),
        ("other\nsing-box version 1.14.3", None),
        ("sing-box version unknown", None),
        ("", None),
    ] {
        assert_eq!(parse_singbox_version(output), version);
    }
}

#[tokio::test]
async fn missing_key_bad_signatures_and_wrong_arch_are_rejected_before_download() -> Result<()> {
    let mut f = Fixture::new("0".repeat(64), "compatible").await?;
    let mut update = signed_update(&f, "v1.14.3", "0".repeat(64))?;
    let key = f.config.ota_public_key.take();
    assert!(update
        .stage(&f.panel, &f.config)
        .await
        .unwrap_err()
        .to_string()
        .contains("refusing unsigned OTA: ota_public_key not configured"));
    f.config.ota_public_key = key;
    for invalid in [
        None,
        Some("???".into()),
        Some(STANDARD.encode([0; 64])),
        Some(signature(
            "wrong-architecture",
            &update.version,
            &update.sha256,
        )),
        Some(signature(release_arch(), "1.14.2", &update.sha256)),
        Some(signature(release_arch(), &update.version, &"1".repeat(64))),
    ] {
        update.signature = invalid;
        assert!(update
            .stage(&f.panel, &f.config)
            .await
            .unwrap_err()
            .to_string()
            .contains("OTA signature verification failed"));
    }
    let valid = signed_update(&f, "1.14.3", "0".repeat(64))?;
    f.config.ota_public_key = Some("00".repeat(31));
    assert!(valid.verify_signature(&f.config).is_err());
    f.config.ota_public_key = Some(format!(
        "{:x}",
        base16ct::HexDisplay(&signing_key().verifying_key().to_bytes())
    ));
    let signed = STANDARD.decode(valid.signature.as_ref().unwrap())?;
    let hex_signed = CoreUpdate {
        signature: Some(format!("{:x}", base16ct::HexDisplay(&signed))),
        ..valid
    };
    hex_signed.verify_signature(&f.config)?;
    assert_eq!(f.requests.lock().unwrap().downloads, 0);
    Ok(())
}

#[tokio::test]
async fn ota_refuses_regular_and_dangling_symlinks() -> Result<()> {
    use std::os::unix::fs::symlink;
    let f = Fixture::new("0".repeat(64), "compatible").await?;
    let target = f.dir.path().join("systemd-core");
    fs::rename(&f.config.singbox_bin, &target)?;
    symlink(&target, &f.config.singbox_bin)?;
    let update = signed_update(&f, "1.14.3", "0".repeat(64))?;
    assert!(update
        .stage(&f.panel, &f.config)
        .await
        .unwrap_err()
        .to_string()
        .contains("symlink"));
    assert_eq!(fs::read_to_string(&target)?, OLD);
    fs::remove_file(&target)?;
    assert!(update
        .stage(&f.panel, &f.config)
        .await
        .unwrap_err()
        .to_string()
        .contains("symlink"));
    assert!(fs::symlink_metadata(&f.config.singbox_bin)?.is_symlink());
    assert_eq!(f.requests.lock().unwrap().downloads, 0);
    Ok(())
}

#[tokio::test]
async fn failed_live_probe_blocks_ota_and_recovers_without_process_restart() -> Result<()> {
    let f = Fixture::new("0".repeat(64), "compatible").await?;
    let mut core = Core::new(&f.config.singbox_bin).await;
    let probe_flag = f.dir.path().join("probe-ready");
    fs::write(
        &f.config.singbox_bin,
        format!(
            "#!/bin/sh\ntest -e '{}' || exit 2\necho 'sing-box version 2.0.0'\n",
            probe_flag.display()
        ),
    )?;
    core.refresh(&f.config.singbox_bin).await;
    assert!(core.local_version.is_empty());
    let update = signed_update(&f, "1.14.3", "0".repeat(64))?;
    assert!(update
        .stage(&f.panel, &f.config)
        .await
        .unwrap_err()
        .to_string()
        .contains("could not verify installed"));
    fs::write(probe_flag, "")?;
    core.refresh(&f.config.singbox_bin).await;
    assert_eq!(core.local_version, "2.0.0");
    let replacement = f.dir.path().join("new-core");
    fs::write(&replacement, OLD)?;
    fs::set_permissions(&replacement, fs::Permissions::from_mode(0o755))?;
    fs::rename(&replacement, &f.config.singbox_bin)?;
    core.refresh(&f.config.singbox_bin).await;
    assert_eq!(core.local_version, "1.13.0");
    assert_eq!(f.requests.lock().unwrap().downloads, 0);
    Ok(())
}

#[tokio::test]
async fn base_only_change_reapplies_same_panel_hash_even_when_unsigned_ota_is_offered() -> Result<()>
{
    let mut f = Fixture::new("0".repeat(64), "compatible").await?;
    f.config.ota_public_key = None;
    f.config.singbox_stats_addr = mock_stats().await?;
    let base = f.dir.path().join("base.json");
    f.config.base_config_path = Some(base.clone());
    f.requests.lock().unwrap().desired = Some(active_desired());
    let mut store = Store::open(f.dir.path())?;
    let mut core = Core::new(&f.config.singbox_bin).await;
    for policy in ["old-policy", "new-policy"] {
        fs::write(&base, json!({"route":{"final":policy}}).to_string())?;
        cycle(&f.config, &f.panel, &mut store, &mut core).await?;
        assert_eq!(store.text("current_hash")?, "stable-panel-hash");
        let active: Value = serde_json::from_slice(&fs::read(&f.config.singbox_config_path)?)?;
        assert_eq!(active["route"]["final"], policy);
        assert!(store.text("last_error")?.contains("refusing unsigned OTA"));
    }
    let applied = fs::read(&f.config.singbox_config_path)?;
    let digest = store.text("current_base_sha256")?;
    for invalid in [None, Some("{"), Some("[]")] {
        if let Some(content) = invalid {
            fs::write(&base, content)?;
        } else {
            fs::remove_file(&base)?;
        }
        assert!(cycle(&f.config, &f.panel, &mut store, &mut core)
            .await
            .is_err());
        assert_eq!(fs::read(&f.config.singbox_config_path)?, applied);
        assert_eq!(store.text("current_base_sha256")?, digest);
    }
    fs::remove_file(&base)?;
    fs::create_dir(&base)?;
    assert!(cycle(&f.config, &f.panel, &mut store, &mut core)
        .await
        .is_err());
    assert_eq!(fs::read(&f.config.singbox_config_path)?, applied);
    let requests = f.requests.lock().unwrap();
    assert_eq!(requests.downloads, 0);
    assert!(requests
        .reports
        .iter()
        .any(|r| r["current_config_hash"] == "stable-panel-hash"));
    assert!(requests.reports.last().unwrap()["traffic"]
        .as_array()
        .is_some_and(|t| !t.is_empty()));
    Ok(())
}

const OLD: &str = "#!/bin/sh\necho 'sing-box version 1.13.0'\n";

fn active_desired() -> Value {
    json!({"core_type":"singbox","log_level":"warn","inbounds":[{
        "protocol":"vless","tag":"entry","listen":"::","listen_port":443,
        "users":[{"uid":"alice","uuid":"test-credential"}]
    }]})
}

#[tokio::test]
async fn individual_revocation_activates_reduced_config_during_stats_outage() -> Result<()> {
    let mut f = Fixture::new("0".repeat(64), "{}").await?;
    f.config.ota_public_key = None;
    f.config.singbox_stats_addr = mock_stats().await?;
    let active_path = f.dir.path().join("config-at-reload");
    f.config.reload_command = Some(serde_json::from_value(json!([
        "cp",
        f.config.singbox_config_path,
        active_path
    ]))?);
    let reduced = active_desired();
    let mut original = reduced.clone();
    original["inbounds"][0]["users"]
        .as_array_mut()
        .unwrap()
        .push(json!({"uid":"bob","uuid":"removed-credential"}));
    let mut store = Store::open(f.dir.path())?;
    crate::singbox::apply(
        &f.config,
        &mut store,
        &serde_json::from_value(original)?,
        "two-users",
    )
    .await?;
    let before: Value = serde_json::from_slice(&fs::read(&active_path)?)?;
    assert_eq!(before["inbounds"][0]["users"].as_array().unwrap().len(), 2);

    f.config.singbox_stats_addr = "http://127.0.0.1:0".into();
    f.requests.lock().unwrap().desired = Some(reduced);
    let mut core = Core::new(&f.config.singbox_bin).await;
    cycle(&f.config, &f.panel, &mut store, &mut core).await?;

    let installed = fs::read(&f.config.singbox_config_path)?;
    assert_eq!(fs::read(&active_path)?, installed);
    let active: Value = serde_json::from_slice(&installed)?;
    assert_eq!(
        active["inbounds"][0]["users"],
        json!([{"name":"alice#direct","uuid":"test-credential","flow":""}])
    );
    assert!(f
        .requests
        .lock()
        .unwrap()
        .reports
        .iter()
        .any(
            |report| report["current_config_hash"] == "stable-panel-hash"
                && report["last_error"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("accounting gap")
        ));
    Ok(())
}

#[tokio::test]
async fn withdrawal_reloads_reduced_credentials_and_reports_unavailable_access_log() -> Result<()> {
    let mut f = Fixture::new("0".repeat(64), "{}").await?;
    let active_path = f.dir.path().join("config-at-reload");
    f.config.reload_command = Some(serde_json::from_value(json!([
        "cp",
        f.config.singbox_config_path,
        active_path
    ]))?);
    f.config.ota_public_key = None;
    let mut reduced = active_desired();
    reduced["security_policy"] = json!({"track_active_ips":true});
    f.requests.lock().unwrap().desired = Some(reduced);
    fs::write(
        &f.config.singbox_config_path,
        br#"{"inbounds":[{"users":[{"name":"revoked"}]}]}"#,
    )?;
    fs::create_dir(crate::singbox::default_access_log_path(&f.config))?;
    let mut store = Store::open(f.dir.path())?;
    let mut core = Core::new(&f.config.singbox_bin).await;
    cycle(&f.config, &f.panel, &mut store, &mut core).await?;
    let active: Value = serde_json::from_slice(&fs::read(active_path)?)?;
    assert_eq!(
        active["inbounds"][0]["users"],
        json!([{"name":"alice#direct","uuid":"test-credential","flow":""}])
    );
    assert!(active["log"].get("output").is_none());
    assert!(crate::singbox::installed_log_path(&f.config).is_none());
    let r = f.requests.lock().unwrap();
    let ack = r.reports.last().unwrap();
    assert_eq!(ack["current_config_hash"], "stable-panel-hash");
    assert!(ack["last_error"]
        .as_str()
        .unwrap()
        .contains("degraded telemetry"));
    Ok(())
}

#[tokio::test]
async fn withdrawal_retries_stderr_if_service_cannot_open_prepared_log() -> Result<()> {
    let mut f = Fixture::new(
        "0".repeat(64),
        r#"{"inbounds":[{"users":[{"name":"revoked"}]}]}"#,
    )
    .await?;
    let active_path = f.dir.path().join("config-at-reload");
    // Restoring this previous config would also fail to restart the service.
    fs::write(
        &f.config.singbox_config_path,
        serde_json::to_vec(&json!({
            "log":{"output":crate::singbox::default_access_log_path(&f.config)},
            "inbounds":[{"users":[{"name":"revoked"}]}]
        }))?,
    )?;
    f.config.reload_command = Some(serde_json::from_value(json!([
        "sh",
        "-ec",
        r#"if grep -q '"output":' "$1"; then echo 'cannot open access.log' >&2; exit 1; fi; cp "$1" "$2""#,
        "reload",
        f.config.singbox_config_path,
        active_path
    ]))?);
    let mut reduced = active_desired();
    reduced["security_policy"] = json!({"track_active_ips":true});
    let mut store = Store::open(f.dir.path())?;
    let start = crate::singbox::apply(
        &f.config,
        &mut store,
        &serde_json::from_value(reduced)?,
        "reduced",
    )
    .await?;
    assert!(start.path.is_none());
    assert!(crate::singbox::installed_matches(
        &f.config,
        &store.text("current_config_sha256")?
    ));
    assert!(store.text("config-activation.json")?.is_empty());
    let installed: Value = serde_json::from_slice(&fs::read(active_path)?)?;
    assert!(installed["log"].get("output").is_none());
    assert_eq!(installed["inbounds"][0]["users"][0]["name"], "alice#direct");
    assert!(store
        .text("activity_warning")?
        .contains("cannot open access.log"));
    Ok(())
}

#[tokio::test]
async fn cycle_follows_installed_log_and_switches_at_activation() -> Result<()> {
    let mut f = Fixture::new("0".repeat(64), "{}").await?;
    f.config.state_dir = f.dir.path().join("state");
    let mut store = Store::open(&f.config.state_dir)?;
    let old = f
        .config
        .singbox_config_path
        .with_file_name("singbox-access.log");
    let new = crate::singbox::default_access_log_path(&f.config);
    assert_ne!(old, new);
    fs::write(
        &f.config.singbox_config_path,
        serde_json::to_vec(&json!({"log":{"level":"info","output":old}}))?,
    )?;
    let logged = |name: &str| {
        format!("INFO inbound/vless[in]: [{name}] inbound connection from 203.0.113.1:9\n")
    };
    fs::write(&old, logged("old-path"))?;
    fs::write(&new, logged("before-enable"))?;
    store.save_activity_state(&crate::store::ActivityState {
        path: Some(old.clone()),
        ..Default::default()
    })?;
    f.config.singbox_stats_addr = mock_stats().await?;
    f.config.ota_public_key = None;
    f.config.reload_command = Some(serde_json::from_value(json!([
        "sh",
        "-ec",
        r#"echo "$2" >> "$1""#,
        "reload",
        new,
        logged("after-reload").trim_end()
    ]))?);
    let mut desired = active_desired();
    desired["security_policy"] = json!({"track_active_ips":true});
    f.requests.lock().unwrap().desired = Some(desired);
    let mut core = Core::new(&f.config.singbox_bin).await;
    cycle(&f.config, &f.panel, &mut store, &mut core).await?;
    let r = f.requests.lock().unwrap();
    let users: Vec<_> = r
        .reports
        .iter()
        .filter_map(|r| r["active_clients"].as_array())
        .flatten()
        .map(|obs| obs["uid"].as_str().unwrap())
        .collect();
    assert_eq!(users, ["old-path", "after-reload"]);
    assert_eq!(store.activity_state()?.path, Some(new));
    Ok(())
}

#[tokio::test]
async fn full_withdrawal_survives_base_failure_and_stats_outage() -> Result<()> {
    let mut f = Fixture::new("0".repeat(64), "{}").await?;
    let base = f.dir.path().join("base.json");
    f.config.base_config_path = Some(base.clone());
    f.config.ota_public_key = None;
    f.config.reload_command = Some(crate::config::CommandSpec::Args(vec!["true".into()]));
    f.config.singbox_stats_addr = "invalid-uri".into();
    f.requests.lock().unwrap().desired =
        Some(json!({"core_type":"singbox","log_level":"warn","inbounds":[]}));
    let mut store = Store::open(f.dir.path())?;
    let mut core = Core::new(&f.config.singbox_bin).await;
    for contents in [None, Some("{"), Some("[]"), Some(r#"{"route":[]}"#)] {
        if let Some(contents) = contents {
            fs::write(&base, contents)?;
        }
        fs::write(
            &f.config.singbox_config_path,
            br#"{"inbounds":[{"users":[{"name":"revoked"}]}]}"#,
        )?;
        cycle(&f.config, &f.panel, &mut store, &mut core).await?;
        let active: Value = serde_json::from_slice(&fs::read(&f.config.singbox_config_path)?)?;
        assert_eq!(active["inbounds"], json!([]));
        assert_eq!(
            active.pointer("/experimental/v2ray_api/stats/users"),
            Some(&json!([]))
        );
        assert_eq!(store.text("current_hash")?, "stable-panel-hash");
    }
    assert!(f
        .requests
        .lock()
        .unwrap()
        .reports
        .iter()
        .any(|r| r["last_error"]
            .as_str()
            .unwrap_or_default()
            .contains("traffic counters unavailable")));
    Ok(())
}

#[tokio::test]
async fn next_poll_repairs_restored_missing_and_untracked_installed_configs() -> Result<()> {
    let mut f = Fixture::new("0".repeat(64), "{}").await?;
    f.config.ota_public_key = None;
    f.config.singbox_stats_addr = mock_stats().await?;
    f.requests.lock().unwrap().desired = Some(active_desired());
    let mut store = Store::open(f.dir.path())?;
    let mut core = Core::new(&f.config.singbox_bin).await;
    cycle(&f.config, &f.panel, &mut store, &mut core).await?;
    let path = &f.config.singbox_config_path;
    let expected = fs::read(path)?;
    for restore in ["changed", "missing", "old-agent-state"] {
        match restore {
            "changed" => fs::write(path, [expected.as_slice(), b"\n"].concat())?,
            "missing" => fs::remove_file(path)?,
            _ => fs::remove_file(store.dir.join("current_config_sha256"))?,
        }
        f.requests.lock().unwrap().reports.clear();
        cycle(&f.config, &f.panel, &mut store, &mut core).await?;
        assert_eq!(fs::read(path)?, expected);
        let r = f.requests.lock().unwrap();
        assert_eq!(r.reports[0]["current_config_hash"], "");
        assert_eq!(
            r.reports.last().unwrap()["current_config_hash"],
            "stable-panel-hash"
        );
    }
    Ok(())
}
const CANDIDATE: &str = r#"#!/bin/sh
case "$1" in
  version) echo 'sing-box version v1.14.3'; echo 'Tags: with_quic,with_v2ray_api' ;;
  check) test "$2" = "-c" && test "$(cat "$3")" = "compatible" || { echo "unsupported config" >&2; exit 1; }
         touch "$3.checked" ;;
  *) exit 2 ;;
esac
"#;

#[derive(Default)]
struct Requests {
    reports: Vec<Value>,
    reject_socket_stats: bool,
    rejected_stats: Vec<Value>,
    downloads: usize,
    desired: Option<Value>,
    reject_lookup: bool,
    lookup_ack: Option<bool>,
    reject_traffic: bool,
}

#[tokio::test]
async fn strict_panel_retries_traffic_and_metrics_only_with_same_id() -> Result<()> {
    let f = Fixture::new("0".repeat(64), "{}").await?;
    f.requests.lock().unwrap().reject_socket_stats = true;
    let traffic = [crate::storage::Traffic {
        uid: "alice".into(),
        tag_suffix: "direct".into(),
        up: 12,
        down: 3,
    }];
    let probe = [serde_json::from_value(
        json!({"service":"test","status":"ok","region":"US","latency_ms":1,"detail":"","checked_at":5}),
    )?];
    let observation = [serde_json::from_value(
        json!({"uid":"alice","tag_suffix":"direct","ip_prefix":"203.0.113.0/24","ip_masked":"203.0.113.*","ip_hash":"test","conn_count":1,"seen_at":5}),
    )?];
    f.panel
        .sync(
            &f.config,
            ("traffic", &traffic),
            Some("legacy"),
            "hash",
            "",
            "",
            &probe,
            &observation,
            (Some(0), Some(3)),
        )
        .await?;
    f.panel
        .sync(
            &f.config,
            ("metrics", &[]),
            None,
            "hash",
            "",
            "",
            &[],
            &[],
            (Some(0), Some(3)),
        )
        .await?;
    let r = f.requests.lock().unwrap();
    assert_eq!((r.rejected_stats.len(), r.reports.len()), (2, 2));
    for (first, retry) in r.rejected_stats.iter().zip(&r.reports) {
        let mut expected = first.clone();
        let stats = expected["sys_stats"].as_object_mut().unwrap();
        assert_eq!(stats.remove("tcp_conns"), Some(json!(0)));
        assert_eq!(stats.remove("udp_conns"), Some(json!(3)));
        for field in ["lookup_report_id", "probe_results", "active_clients"] {
            let stripped = expected.as_object_mut().unwrap().remove(field);
            assert_eq!(stripped.is_some(), first["report_id"] == "traffic");
        }
        assert_eq!(retry, &expected);
    }
    Ok(())
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x45; 32])
}

#[tokio::test]
async fn control_sync_applies_revocations_despite_an_unreportable_traffic_row() -> Result<()> {
    let mut f = Fixture::new("0".repeat(64), "compatible").await?;
    f.config.singbox_stats_addr = mock_stats().await?;
    {
        let mut r = f.requests.lock().unwrap();
        r.desired = Some(json!({"core_type":"singbox","log_level":"warn","inbounds":[]}));
        r.reject_traffic = true;
    }
    let mut store = Store::open(f.dir.path())?;
    let mut core = Core::new(&f.config.singbox_bin).await;
    cycle(&f.config, &f.panel, &mut store, &mut core).await?;
    assert_eq!(store.text("current_hash")?, "stable-panel-hash");
    let archive = fs::read_dir(store.dir.join("rejected_traffic"))?
        .next()
        .unwrap()?;
    let rejected: Value = serde_json::from_slice(&fs::read(archive.path())?)?;
    assert_eq!(rejected["traffic"][0]["up"], 1);
    drop(store);
    let mut store = Store::open(f.dir.path())?;
    f.requests.lock().unwrap().reject_traffic = false;
    cycle(&f.config, &f.panel, &mut store, &mut core).await?;
    let r = f.requests.lock().unwrap();
    assert_ne!(r.reports[0]["report_id"], rejected["report_id"]);
    assert_eq!(r.reports[0]["traffic"], json!([]));
    assert_ne!(r.reports[1]["report_id"], rejected["report_id"]);
    assert_eq!(r.reports[1]["traffic"][0]["up"], 2 + 3 + 4);
    Ok(())
}

#[tokio::test]
async fn legacy_lookup_falls_back_on_old_panels_and_unblocks_migration_on_upgrade() -> Result<()> {
    let f = Fixture::new("0".repeat(64), "compatible").await?;
    let rows = (0..750)
        .map(|n| json!({"uid":n.to_string(),"tag_suffix":"direct","up":1,"down":0}))
        .collect::<Vec<_>>();
    fs::write(
        f.dir.path().join("pending_traffic.json"),
        serde_json::to_vec(&json!({"report_id":"legacy","traffic":rows}))?,
    )?;
    let mut store = Store::open(f.dir.path())?;
    let mut core = Core::new(&f.config.singbox_bin).await;
    f.requests.lock().unwrap().reject_lookup = true;
    cycle(&f.config, &f.panel, &mut store, &mut core).await?;
    assert_eq!(store.legacy_report_id(), Some("legacy"));
    {
        let mut r = f.requests.lock().unwrap();
        assert_eq!(r.reports.len(), 1);
        assert!(r.reports[0].get("lookup_report_id").is_none());
        r.reject_lookup = false;
        r.lookup_ack = Some(false);
    }
    cycle(&f.config, &f.panel, &mut store, &mut core).await?;
    assert_eq!(store.legacy_report_id(), None);
    let r = f.requests.lock().unwrap();
    assert_eq!(r.reports[1]["lookup_report_id"], "legacy");
    assert_eq!(r.reports[2]["traffic"].as_array().unwrap().len(), 500);
    assert_eq!(r.reports[3]["traffic"].as_array().unwrap().len(), 250);
    Ok(())
}

#[tokio::test]
async fn failing_post_reload_health_check_atomically_restores_and_restarts_config() -> Result<()> {
    let mut f = Fixture::new("0".repeat(64), "{}").await?;
    let calls = f.dir.path().join("reloads");
    f.config.reload_command = Some(crate::config::CommandSpec::Args(vec![
        "/bin/sh".into(),
        "-c".into(),
        "cat \"$1\" >> \"$2\"".into(),
        "reload".into(),
        f.config.singbox_config_path.display().to_string(),
        calls.display().to_string(),
    ]));
    let mut store = Store::open(f.dir.path())?;
    let state = serde_json::from_value(active_desired())?;
    let error = crate::singbox::apply(&f.config, &mut store, &state, "changed")
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("post-activation sing-box stats check"));
    assert_eq!(fs::read_to_string(&f.config.singbox_config_path)?, "{}");
    let reloads = fs::read_to_string(calls)?;
    assert!(reloads.contains("experimental") && reloads.ends_with("{}"));
    assert_eq!(store.text("config-activation.json")?, "");
    assert_eq!(store.text("current_hash")?, "");
    Ok(())
}

fn signature(arch: &str, version: &str, digest: &str) -> String {
    let message = format!("singplane-ota-v1\n{arch}\n{version}\n{digest}\n");
    STANDARD.encode(signing_key().sign(message.as_bytes()).to_bytes())
}

fn signed_update(f: &Fixture, version: &str, sha256: String) -> Result<CoreUpdate> {
    Ok(CoreUpdate {
        signature: Some(signature(release_arch(), version, &sha256)),
        version: version.into(),
        url: f.config.panel_url.join("core")?.into(),
        sha256,
    })
}

struct Fixture {
    dir: TempDir,
    config: Config,
    panel: Panel,
    requests: Arc<Mutex<Requests>>,
}

impl Fixture {
    async fn new(sha: String, config_contents: &str) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let bin = dir.path().join("sing-box");
        fs::write(&bin, OLD)?;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))?;
        let config_path = dir.path().join("config");
        fs::write(&config_path, config_contents)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = format!("http://{}", listener.local_addr()?);
        let offer = json!({"ok":true,"need_sync":false,"core_update":{
            "version":"v1.14.3", "url":format!("{address}/core"), "sha256":sha,
            "signature": signature(release_arch(), "v1.14.3", &sha)
        }});
        let requests = Arc::new(Mutex::new(Requests::default()));
        let capture = requests.clone();
        tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let capture = capture.clone();
                let offer = offer.clone();
                tokio::spawn(async move {
                    let handler = service_fn(move |req: Request<Incoming>| {
                        let capture = capture.clone();
                        let offer = offer.clone();
                        async move {
                            let body = match (req.method().as_str(), req.uri().path()) {
                                ("POST", "/api/v1/agent/sync") => {
                                    assert_eq!(req.headers()["authorization"], "Bearer test-token");
                                    let body = req.into_body().collect().await.unwrap().to_bytes();
                                    let report: Value = serde_json::from_slice(&body).unwrap();
                                    let mut captured = capture.lock().unwrap();
                                    let mut response = offer;
                                    if captured.reject_socket_stats
                                        && report["sys_stats"].get("tcp_conns").is_some()
                                    {
                                        captured.rejected_stats.push(report);
                                        return Ok(Response::builder()
                                            .status(400)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap());
                                    }
                                    if captured.reject_traffic
                                        && !report["traffic"].as_array().unwrap().is_empty()
                                    {
                                        return Ok(Response::builder()
                                            .status(413)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap());
                                    }
                                    if report.get("lookup_report_id").is_some() {
                                        if captured.reject_lookup {
                                            return Ok(Response::builder()
                                                .status(400)
                                                .body(Full::new(Bytes::new()))
                                                .unwrap());
                                        }
                                        response["report_acknowledged"] =
                                            json!(captured.lookup_ack);
                                    }
                                    if let Some(desired) = captured.desired.as_ref() {
                                        response["config_hash"] = json!("stable-panel-hash");
                                        if report["current_config_hash"] != "stable-panel-hash" {
                                            response["need_sync"] = json!(true);
                                            response["desired_state"] = desired.clone();
                                        }
                                    }
                                    captured.reports.push(report);
                                    Bytes::from(response.to_string())
                                }
                                ("GET", "/core") => {
                                    assert!(req.headers().get("authorization").is_none());
                                    capture.lock().unwrap().downloads += 1;
                                    Bytes::from_static(CANDIDATE.as_bytes())
                                }
                                _ => panic!("unexpected request"),
                            };
                            Ok::<_, Infallible>(Response::new(Full::new(body)))
                        }
                    });
                    http1::Builder::new()
                        .serve_connection(TokioIo::new(socket), handler)
                        .await
                        .unwrap();
                });
            }
        });
        let config: Config = serde_json::from_value(json!({
            "panel_url":address, "node_token":"test-token", "singbox_bin":bin,
            "ota_public_key":STANDARD.encode(signing_key().verifying_key().to_bytes()),
            "singbox_config_path":config_path, "singbox_stats_addr":"http://127.0.0.1:0",
            "state_dir":dir.path(), "reload_mode":"sighup", "reload_command":[
                "/bin/sh", "-ec", r#"cp "$1/pending_traffic.json" "$1/at-reload" && "$1/sing-box" version > "$1/active-version""#,
                "reload", dir.path()
            ]
        }))?;
        Ok(Self {
            panel: Panel::new(&config)?,
            dir,
            config,
            requests,
        })
    }
}

// Serve real gRPC frames and inspect the destructive query the running agent sends.
pub(crate) async fn mock_stats() -> Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = format!("http://{}", listener.local_addr()?);
    let queries = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let queries = queries.clone();
            tokio::spawn(async move {
                // The agent's separate core_alive TCP probes stop before the h2 handshake.
                let Ok(mut connection) = h2::server::handshake(socket).await else {
                    return;
                };
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    let queries = queries.clone();
                    tokio::spawn(async move {
                        assert_eq!(
                            request.uri().path(),
                            "/v2ray.core.app.stats.command.StatsService/QueryStats"
                        );
                        let mut body = request.into_body();
                        let mut bytes = Vec::new();
                        while let Some(chunk) = body.data().await {
                            bytes.extend_from_slice(&chunk.unwrap());
                        }
                        let query = QueryStatsRequest::decode(&bytes[5..]).unwrap();
                        let count = if query.reset {
                            assert_eq!(query.pattern, "user>>>");
                            assert_eq!(query.patterns, ["user>>>"]);
                            queries.fetch_add(1, Ordering::SeqCst) as i64 + 1
                        } else {
                            assert_eq!(query.pattern, "singplane-agent-health");
                            0
                        };
                        let reply = QueryStatsResponse {
                            stat: vec![Stat {
                                name: "user>>>alice#direct>>>traffic>>>uplink".into(),
                                value: count,
                            }],
                        };
                        let mut frame = BytesMut::new();
                        frame.put_u8(0);
                        frame.put_u32(reply.encoded_len() as u32);
                        reply.encode(&mut frame).unwrap();
                        let headers = Response::builder()
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let mut stream = respond.send_response(headers, false).unwrap();
                        stream.send_data(frame.freeze(), false).unwrap();
                        let mut trailers = http::HeaderMap::new();
                        trailers.insert("grpc-status", "0".parse().unwrap());
                        stream.send_trailers(trailers).unwrap();
                    });
                }
            });
        }
    });
    Ok(address)
}

#[tokio::test]
async fn replacement_clamps_legacy_config_permissions_and_preserves_ownership() -> Result<()> {
    let mut f = Fixture::new("0".repeat(64), "compatible").await?;
    f.config.singbox_stats_addr = mock_stats().await?;
    let path = f.dir.path().join("config.json");
    f.config.singbox_config_path = path.clone();
    if fs::metadata(f.dir.path())?.gid() == 0 {
        std::os::unix::fs::chown(f.dir.path(), None, Some(65534))?;
    }
    let mut store = Store::open(f.dir.path())?;
    let state =
        serde_json::from_value(json!({"core_type":"singbox","log_level":"warn","inbounds":[]}))?;
    crate::singbox::apply(&f.config, &mut store, &state, "new").await?;
    let parent_gid = fs::metadata(f.dir.path())?.gid();
    assert_ne!(parent_gid, 0);
    assert_eq!(fs::metadata(&path)?.gid(), parent_gid);
    assert_eq!(fs::metadata(&path)?.mode() & 0o7777, 0o640);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    let old = fs::metadata(&path)?;
    crate::singbox::apply(&f.config, &mut store, &state, "replacement").await?;
    let new = fs::metadata(path)?;
    assert_ne!(old.ino(), new.ino());
    assert_eq!((new.uid(), new.gid()), (old.uid(), old.gid()));
    assert_eq!(
        new.mode() & 0o7777,
        if old.gid() == 0 { 0o600 } else { 0o640 }
    );
    if new.uid() == 0 {
        std::os::unix::fs::chown(f.dir.path(), None, Some(0))?;
        fs::remove_file(&f.config.singbox_config_path)?;
        crate::singbox::apply(&f.config, &mut store, &state, "root-group").await?;
        let root_file = fs::metadata(&f.config.singbox_config_path)?;
        assert_eq!(
            (root_file.uid(), root_file.gid(), root_file.mode() & 0o7777),
            (0, 0, 0o600)
        );
    }
    Ok(())
}

#[tokio::test]
async fn sync_installs_checked_binary_and_reports_durable_tail_and_new_version() -> Result<()> {
    let mut f = Fixture::new(
        format!("{:X}", base16ct::HexDisplay(&Sha256::digest(CANDIDATE))),
        "compatible",
    )
    .await?;
    f.config.singbox_stats_addr = mock_stats().await?;
    let mut core = Core::new(&f.config.singbox_bin).await;
    let mut store = Store::open(f.dir.path())?;
    store.set_text("last_error", "old error")?;
    let old = fs::File::open(&f.config.singbox_bin)?;
    cycle(&f.config, &f.panel, &mut store, &mut core).await?;
    assert_eq!(store.text("last_error")?, "");
    assert_eq!(store.text("core_restart_pending")?, "");
    assert_eq!(core.local_version, "1.14.3");
    assert!(f.dir.path().join("config.checked").exists());
    let new = fs::metadata(&f.config.singbox_bin)?;
    assert_ne!(old.metadata()?.ino(), new.ino());
    assert_eq!(new.mode() & 0o777, 0o755);
    assert_eq!(fs::read_to_string(&f.config.singbox_bin)?, CANDIDATE);
    assert!(store.text("active-version")?.contains("v1.14.3"));
    let tail: Value = serde_json::from_str(&store.text("at-reload")?)?;
    let captured = f.requests.lock().unwrap();
    assert_eq!(captured.downloads, 1);
    assert_eq!(captured.reports.len(), 2);
    assert_eq!(captured.reports[0]["traffic"][0]["up"], 1);
    assert_eq!(tail["traffic"][0]["up"], 2);
    assert_eq!(captured.reports[1]["traffic"], tail["traffic"]);
    assert_eq!(captured.reports[0]["sys_stats"]["core_version"], "1.13.0");
    assert_eq!(captured.reports[1]["sys_stats"]["core_version"], "1.14.3");
    assert_eq!(
        captured.reports[1]["sys_stats"]["arch"],
        if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "amd64"
        }
    );
    Ok(())
}

async fn verify_rejected(sha: String, contents: &str, message: &str) -> Result<()> {
    let f = Fixture::new(sha, contents).await?;
    let mut store = Store::open(f.dir.path())?;
    let mut core = Core::new(&f.config.singbox_bin).await;
    let original = fs::metadata(&f.config.singbox_bin)?.ino();
    for _ in 0..2 {
        cycle(&f.config, &f.panel, &mut store, &mut core).await?;
        assert!(store.text("last_error")?.contains(message));
        assert_eq!(fs::metadata(&f.config.singbox_bin)?.ino(), original);
        assert_eq!(fs::read_to_string(&f.config.singbox_bin)?, OLD);
        assert_eq!(core.local_version, "1.13.0");
        assert!(fs::read_dir(f.dir.path())?.all(|entry| !entry
            .unwrap()
            .file_name()
            .as_encoded_bytes()
            .starts_with(b".sing-box.ota.")));
    }
    assert!(!f.dir.path().join("active-version").exists());
    let requests = f.requests.lock().unwrap();
    assert_eq!(requests.downloads, 1);
    assert_eq!(requests.reports.len(), 2);
    assert!(requests.reports[1]["last_error"]
        .as_str()
        .unwrap()
        .contains(message));
    Ok(())
}

#[tokio::test]
async fn mismatched_sha_preserves_binary_and_backs_off() -> Result<()> {
    verify_rejected("0".repeat(64), "compatible", "SHA-256 mismatch").await
}

#[tokio::test]
async fn incompatible_config_preserves_binary_and_reports_check_error() -> Result<()> {
    verify_rejected(
        format!("{:x}", base16ct::HexDisplay(&Sha256::digest(CANDIDATE))),
        "incompatible",
        "unsupported config",
    )
    .await
}

#[tokio::test]
async fn cross_origin_downloads_are_rejected_before_request() -> Result<()> {
    let mut f = Fixture::new("0".repeat(64), "compatible").await?;
    for (panel_url, offer_url) in [
        ("https://panel.example", "https://other.example/core"),
        ("https://panel.example:8443", "https://panel.example/core"),
        ("https://panel.example", "http://panel.example/core"),
        ("http://localhost", "http://127.0.0.1/core"),
        ("http://localhost", "http://localhost:8080/core"),
        ("http://localhost", "http://other.example/core"),
        ("http://localhost", "file:///tmp/sing-box"),
    ] {
        f.config.panel_url = reqwest::Url::parse(panel_url)?;
        let panel = Panel::new(&f.config)?;
        let error = panel.download(offer_url).await.unwrap_err();
        assert!(
            error.to_string().contains("must match the panel origin"),
            "{error}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn downgrade_is_recorded_before_any_download() -> Result<()> {
    let f = Fixture::new("0".repeat(64), "compatible").await?;
    let mut store = Store::open(f.dir.path())?;
    let mut core = Core::new(&f.config.singbox_bin).await;
    fs::write(&f.config.singbox_bin, OLD.replace("1.13.0", "1.14.3"))?;
    for target in ["1.14.2", "1.13.9", "1.14.3-rc.10"] {
        let update = signed_update(&f, &format!("v{target}"), "0".repeat(64))?;
        core.reconcile(&f.config, &f.panel, &mut store, Some(&update), "")
            .await?;
        assert!(store
            .text("last_error")?
            .contains(&format!("refusing core downgrade from 1.14.3 to {target}")));
        assert_eq!(f.requests.lock().unwrap().downloads, 0);
        assert_eq!(store.text("core_restart_pending")?, "");
    }
    Ok(())
}

// The declared-length case sends headers only. The chunked case crosses the
// limit by one byte without buffering a full-sized artifact in the test server.
async fn oversized_panel(limit: usize, chunked: bool) -> Result<reqwest::Url> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = reqwest::Url::parse(&format!("http://{}", listener.local_addr()?))?;
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        let mut request = [0; 4096];
        socket.read(&mut request).await?;
        if chunked {
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await?;
            let chunk = vec![0; 65536];
            for _ in 0..limit / chunk.len() {
                socket.write_all(b"10000\r\n").await?;
                socket.write_all(&chunk).await?;
                socket.write_all(b"\r\n").await?;
            }
            socket.write_all(b"1\r\nx\r\n0\r\n\r\n").await?;
        } else {
            let headers = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", limit + 1);
            socket.write_all(headers.as_bytes()).await?;
        }
        Ok::<_, std::io::Error>(())
    });
    Ok(url)
}

#[tokio::test]
async fn oversized_core_is_rejected_and_candidate_is_removed() -> Result<()> {
    let mut f = Fixture::new("0".repeat(64), "compatible").await?;
    for chunked in [false, true] {
        f.config.panel_url = oversized_panel(64 * 1024 * 1024, chunked).await?;
        let panel = Panel::new(&f.config)?;
        let update = signed_update(&f, "1.14.3", "0".repeat(64))?;
        let error = update.stage(&panel, &f.config).await.unwrap_err();
        assert!(error.to_string().contains("exceeds 64 MiB"), "{error:#}");
        assert!(fs::read_dir(f.dir.path())?.all(|entry| !entry
            .unwrap()
            .file_name()
            .as_encoded_bytes()
            .starts_with(b".sing-box.ota.")));
        assert_eq!(fs::read_to_string(&f.config.singbox_bin)?, OLD);
    }
    Ok(())
}

#[tokio::test]
async fn oversized_sync_is_rejected_before_json_decode() -> Result<()> {
    let mut f = Fixture::new("0".repeat(64), "compatible").await?;
    for chunked in [false, true] {
        f.config.panel_url = oversized_panel(4 * 1024 * 1024, chunked).await?;
        let panel = Panel::new(&f.config)?;
        let error = panel
            .sync(
                &f.config,
                ("test", &[]),
                None,
                "",
                "",
                "",
                &[],
                &[],
                (None, None),
            )
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("exceeds 4 MiB"), "{error:#}");
    }
    Ok(())
}

#[tokio::test]
async fn changed_digest_retries_and_failed_activation_restores_previous_binary() -> Result<()> {
    use crate::config::CommandSpec;
    let mut f = Fixture::new("0".repeat(64), "compatible").await?;
    f.config.singbox_stats_addr = mock_stats().await?;
    let mut store = Store::open(f.dir.path())?;
    let mut core = Core::new(&f.config.singbox_bin).await;
    cycle(&f.config, &f.panel, &mut store, &mut core).await?;
    let previous_error = store.text("last_error")?;
    assert!(previous_error.contains("SHA-256 mismatch"));
    let reload = f
        .config
        .reload_command
        .replace(CommandSpec::Args(vec!["/bin/false".into()]));
    let update = signed_update(
        &f,
        "1.14.3",
        format!("{:x}", base16ct::HexDisplay(&Sha256::digest(CANDIDATE))),
    )?;
    core.reconcile(
        &f.config,
        &f.panel,
        &mut store,
        Some(&update),
        &previous_error,
    )
    .await?;
    let restart_error = store.text("last_error")?;
    assert!(restart_error.contains("reload sing-box"), "{restart_error}");
    assert_eq!(fs::read_to_string(&f.config.singbox_bin)?, OLD);
    assert_eq!(
        fs::metadata(f.dir.path().join("core-activation.backup"))?.mode() & 0o777,
        0o600
    );
    assert!(!store.text("core-activation.json")?.is_empty());
    assert_eq!(fs::metadata(&f.config.singbox_bin)?.mode() & 0o777, 0o755);
    f.config.reload_command = reload;
    drop(store);
    let mut store = Store::open(f.dir.path())?;
    let mut core = Core::new(&f.config.singbox_bin).await;
    Artifact::Binary.recover(&f.config, &store).await?;
    core.reconcile(&f.config, &f.panel, &mut store, None, &restart_error)
        .await?;
    assert!(store.text("active-version")?.contains("1.13.0"));
    assert_eq!(store.text("core-activation.json")?, "");
    assert_eq!(store.text("last_error")?, "");
    assert_eq!(f.requests.lock().unwrap().downloads, 2);
    Ok(())
}
