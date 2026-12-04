use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

const BATCH_LIMIT: usize = 500;
const LEGACY_PANEL_LIMIT: usize = 2000;
// Leave room in the 4 MiB request for node status and diagnostics.
const BATCH_BYTES: usize = 3 * 1024 * 1024;

fn batch_len(rows: &[Traffic]) -> Result<usize> {
    let mut bytes = 2; // JSON array delimiters
    for (i, row) in rows.iter().take(BATCH_LIMIT).enumerate() {
        bytes += serde_json::to_vec(row)?.len() + usize::from(i != 0);
        if bytes > BATCH_BYTES {
            return Ok(i);
        }
    }
    Ok(rows.len().min(BATCH_LIMIT))
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Traffic {
    pub uid: String,
    pub tag_suffix: String,
    pub up: u64,
    pub down: u64,
}

// Once report_id is set, traffic is immutable until the panel acknowledges it.
// Later polls accumulate separately even if the previous HTTP response was lost.
#[derive(Default, Deserialize, Serialize)]
struct Pending {
    report_id: Option<String>,
    traffic: Vec<Traffic>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    oversized: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    queued: Vec<Traffic>,
    // These rows may already have been credited by a panel before the upgrade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    legacy: Option<LegacyReport>,
}

#[derive(Deserialize, Serialize)]
struct LegacyReport {
    id: String,
    rows: Vec<Traffic>,
}

pub struct Store {
    pub(crate) dir: PathBuf,
    pending: Pending,
    dirty: bool,
    lock: File,
}

impl Drop for Store {
    fn drop(&mut self) {
        // A concurrently spawning child may still hold a forked descriptor until exec.
        let _ = self.lock.unlock();
    }
}

pub fn tmp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    PathBuf::from(name)
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub(crate) fn sync_parent(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(parent(path))?.sync_all()?;
    Ok(())
}

pub(crate) fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

// The single writer owns both its state and the sing-box candidate while the lock is held.
pub fn write_candidate(path: &Path, bytes: &[u8]) -> Result<PathBuf> {
    fs::create_dir_all(parent(path))?;
    let tmp = tmp_path(path);
    remove_if_present(&tmp)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(tmp)
}

pub fn install_candidate(tmp: &Path, path: &Path) -> Result<()> {
    fs::rename(tmp, path)?;
    sync_parent(path)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    install_candidate(&write_candidate(path, bytes)?, path)
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)?;
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("agent.lock"))?;
        lock.try_lock()
            .context("acquire exclusive node state lock")?;
        let pending = read_optional(&dir.join("pending_traffic.json"))?
            .map(|data| serde_json::from_slice(&data))
            .transpose()
            .context("read pending traffic")?
            .unwrap_or_default();
        let mut store = Self {
            dir: dir.into(),
            pending,
            dirty: false,
            lock,
        };
        if !store.pending.oversized
            && store.pending.report_id.is_some()
            && store.pending.traffic.len() > batch_len(&store.pending.traffic)?
        {
            // An older agent could seal a single over-budget row while a different
            // receipt lookup was pending. Its original ID may already be credited.
            if store.pending.legacy.is_some() && store.pending.traffic.len() <= LEGACY_PANEL_LIMIT {
                let id = store.pending.report_id.clone().unwrap();
                store.quarantine(
                    &id,
                    "credit unknown; another legacy receipt lookup is pending",
                )?;
                return Ok(store);
            }
            let pending = &mut store.pending;
            let id = pending.report_id.take().unwrap();
            if pending.traffic.len() <= LEGACY_PANEL_LIMIT {
                pending.legacy = Some(LegacyReport {
                    id,
                    rows: std::mem::take(&mut pending.traffic),
                });
            }
            pending.traffic.append(&mut pending.queued);
            store.dirty = true;
            store.flush()?;
        }
        Ok(store)
    }

    pub fn text(&self, name: &str) -> Result<String> {
        Ok(String::from_utf8(
            read_optional(&self.dir.join(name))?.unwrap_or_default(),
        )?)
    }

    pub fn set_text(&self, name: &str, value: &str) -> Result<()> {
        atomic_write(&self.dir.join(name), value.as_bytes())
    }

    pub fn flush(&mut self) -> Result<()> {
        if self.dirty {
            let path = self.dir.join("pending_traffic.json");
            if self.pending.report_id.is_none()
                && self.pending.traffic.is_empty()
                && self.pending.queued.is_empty()
                && self.pending.legacy.is_none()
            {
                remove_if_present(&path)?;
                sync_parent(&path)?;
            } else {
                atomic_write(&path, &serde_json::to_vec(&self.pending)?)?;
            }
            self.dirty = false;
        }
        Ok(())
    }

    pub fn merge(&mut self, delta: Vec<Traffic>) -> Result<()> {
        if !delta.is_empty() {
            let target = if self.pending.report_id.is_some() {
                &mut self.pending.queued
            } else {
                &mut self.pending.traffic
            };
            let mut totals = BTreeMap::new();
            for row in target.drain(..).chain(delta) {
                let entry = totals
                    .entry((row.uid, row.tag_suffix))
                    .or_insert((0u64, 0u64));
                entry.0 += row.up;
                entry.1 += row.down;
            }
            *target = totals
                .into_iter()
                .map(|((uid, tag_suffix), (up, down))| Traffic {
                    uid,
                    tag_suffix,
                    up,
                    down,
                })
                .collect();
            self.dirty = true;
        }
        self.flush()
    }

    pub fn seal(&mut self) -> Result<(&str, &[Traffic])> {
        loop {
            if self.pending.report_id.is_some() {
                if !self.pending.oversized {
                    break;
                }
                self.flush()?;
                let id = self.pending.report_id.clone().unwrap();
                self.quarantine(&id, "single row exceeds encoded batch limit")?;
                continue;
            }
            let count = batch_len(&self.pending.traffic)?;
            let oversized = count == 0 && !self.pending.traffic.is_empty();
            let take = if oversized { 1 } else { count };
            if self.pending.traffic.len() > take {
                self.pending.queued = self.pending.traffic.split_off(take);
            }
            self.pending.report_id = Some(Uuid::new_v4().to_string());
            self.pending.oversized = oversized;
            self.dirty = true;
        }
        self.flush()?;
        Ok((
            self.pending.report_id.as_deref().unwrap(),
            &self.pending.traffic,
        ))
    }

    pub fn legacy_report_id(&self) -> Option<&str> {
        self.pending.legacy.as_ref().map(|r| r.id.as_str())
    }

    pub fn quarantine(&mut self, report_id: &str, reason: &str) -> Result<()> {
        ensure!(
            self.pending.report_id.as_deref() == Some(report_id),
            "wrong rejected report"
        );
        // Older report IDs are opaque. Hash them before using them as filenames.
        use sha2::{Digest, Sha256};
        let name = format!(
            "{:x}.json",
            base16ct::HexDisplay(&Sha256::digest(report_id.as_bytes()))
        );
        let dir = self.dir.join("rejected_traffic");
        fs::create_dir_all(&dir)?;
        sync_parent(&dir)?;
        let record = serde_json::json!({
            "report_id": report_id, "reason": reason, "traffic": self.pending.traffic
        });
        atomic_write(&dir.join(name), &serde_json::to_vec(&record)?)?;
        self.acknowledge(report_id, None)
    }

    pub fn acknowledge(&mut self, report_id: &str, legacy_ack: Option<bool>) -> Result<()> {
        ensure!(
            self.pending.report_id.as_deref() == Some(report_id),
            "wrong report acknowledgement"
        );
        self.pending.report_id = None;
        self.pending.oversized = false;
        self.pending.traffic = std::mem::take(&mut self.pending.queued);
        if let Some(credited) = legacy_ack {
            if let Some(mut legacy) = self.pending.legacy.take() {
                if !credited {
                    self.pending.traffic.append(&mut legacy.rows);
                }
            }
        }
        self.dirty = true;
        self.flush()
    }

    pub fn has_traffic(&self) -> bool {
        !self.pending.traffic.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delta(up: u64, down: u64) -> Traffic {
        Traffic {
            uid: "u1".into(),
            tag_suffix: "jp1".into(),
            up,
            down,
        }
    }

    #[test]
    fn retry_keeps_sealed_report_and_merges_new_deltas_across_restarts() -> Result<()> {
        let dir = std::env::temp_dir().join(Uuid::new_v4().to_string());
        let mut store = Store::open(&dir)?;
        assert!(Store::open(&dir).is_err());
        store.merge(vec![delta(1, 0), delta(0, 7)])?;
        let first = store.seal()?.0.to_owned();
        store.merge(vec![delta(4, 0)])?;
        drop(store);
        let mut store = Store::open(&dir)?;
        store.merge(vec![delta(2, 3)])?;
        assert_eq!(store.seal()?, (first.as_str(), &[delta(1, 7)][..]));
        assert!(store.acknowledge("wrong", None).is_err());
        store.acknowledge(&first, None)?;
        drop(store);
        let mut store = Store::open(&dir)?;
        let (second, rows) = store.seal()?;
        assert_ne!(first, second);
        assert_eq!(rows, &[delta(6, 3)]);
        let second = second.to_owned();
        store.acknowledge(&second, None)?;
        assert!(!dir.join("pending_traffic.json").exists());
        drop(store);
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn corrupt_queue_is_preserved() -> Result<()> {
        let dir = std::env::temp_dir().join(Uuid::new_v4().to_string());
        fs::create_dir(&dir)?;
        let path = dir.join("pending_traffic.json");
        fs::write(&path, b"{")?;
        assert!(Store::open(&dir).is_err());
        assert_eq!(fs::read(&path)?, b"{");
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    fn rows(count: usize) -> Vec<Traffic> {
        (0..count)
            .map(|n| Traffic {
                uid: format!("u{n:04}"),
                ..delta(n as u64 + 1, 0)
            })
            .collect()
    }

    #[test]
    fn both_new_backlogs_and_rejected_old_seals_drain_in_bounded_immutable_batches() -> Result<()> {
        for migrated in [false, true] {
            let dir = tempfile::tempdir()?;
            let expected = rows(2500);
            if migrated {
                let legacy = serde_json::json!({"report_id":"never-accepted","traffic":expected,"queued":[delta(1,1)]});
                fs::write(
                    dir.path().join("pending_traffic.json"),
                    serde_json::to_vec(&legacy)?,
                )?;
            }
            let mut store = Store::open(dir.path())?;
            if !migrated {
                store.merge(expected.clone())?;
            }
            let mut received = Vec::new();
            let mut ids = std::collections::HashSet::new();
            while store.has_traffic() {
                let (id, chunk) = store.seal()?;
                assert!(chunk.len() <= BATCH_LIMIT);
                let id = id.to_owned();
                assert!(ids.insert(id.clone()));
                let chunk = chunk.to_vec();
                drop(store);
                store = Store::open(dir.path())?;
                assert_eq!(store.seal()?, (id.as_str(), chunk.as_slice()));
                received.extend(chunk);
                store.acknowledge(&id, None)?;
            }
            assert_eq!(&received[..2500], &expected);
            assert_eq!(received.len(), 2500 + usize::from(migrated));
        }
        Ok(())
    }

    #[test]
    fn ambiguous_pre_upgrade_report_waits_for_receipt_while_new_traffic_flows() -> Result<()> {
        for credited in [false, true] {
            let dir = tempfile::tempdir()?;
            let expected = rows(600);
            let legacy = serde_json::json!({"report_id":"possibly-credited","traffic":expected,"queued":[delta(7,7)]});
            fs::write(
                dir.path().join("pending_traffic.json"),
                serde_json::to_vec(&legacy)?,
            )?;
            let mut store = Store::open(dir.path())?;
            let (id, chunk) = store.seal()?;
            assert_eq!(chunk, &[delta(7, 7)]);
            let id = id.to_owned();
            store.acknowledge(&id, None)?;
            drop(store);
            let mut store = Store::open(dir.path())?;
            assert_eq!(store.legacy_report_id(), Some("possibly-credited"));
            let id = store.seal()?.0.to_owned();
            store.acknowledge(&id, Some(credited))?;
            assert_eq!(store.legacy_report_id(), None);
            let mut received = Vec::new();
            while store.has_traffic() {
                let (id, chunk) = store.seal()?;
                assert!(chunk.len() <= BATCH_LIMIT);
                let id = id.to_owned();
                received.extend_from_slice(chunk);
                store.acknowledge(&id, None)?;
            }
            assert_eq!(received, if credited { vec![] } else { expected });
        }
        Ok(())
    }

    #[test]
    fn batches_bound_encoded_bytes_for_long_escaped_identifiers() -> Result<()> {
        let mut heavy = rows(8);
        for row in &mut heavy {
            row.tag_suffix = "\"".repeat(256 * 1024);
        }
        let count = batch_len(&heavy)?;
        assert!((1..8).contains(&count));
        assert!(serde_json::to_vec(&heavy[..count])?.len() <= BATCH_BYTES);
        assert!(serde_json::to_vec(&heavy[..=count])?.len() > BATCH_BYTES);
        Ok(())
    }

    #[test]
    fn one_oversized_row_is_archived_before_submitting_later_rows() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut backlog = rows(2);
        backlog[0].tag_suffix = "x".repeat(BATCH_BYTES);
        let mut store = Store::open(dir.path())?;
        store.merge(backlog.clone())?;
        let (id, batch) = store.seal()?;
        assert_eq!(batch, &backlog[1..]);
        let id = id.to_owned();
        drop(store);
        let mut store = Store::open(dir.path())?;
        assert_eq!(store.seal()?, (id.as_str(), &backlog[1..]));
        let archive = fs::read_dir(dir.path().join("rejected_traffic"))?
            .next()
            .unwrap()?;
        let record: serde_json::Value = serde_json::from_slice(&fs::read(archive.path())?)?;
        assert_eq!(record["traffic"], serde_json::to_value(&backlog[..1])?);
        Ok(())
    }

    #[test]
    fn old_oversized_seal_and_unrelated_receipt_survive_migration_together() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let row = Traffic {
            uid: "x".repeat(BATCH_BYTES),
            ..delta(1, 0)
        };
        let old = serde_json::json!({
            "report_id":"ambiguous", "traffic":[row], "queued":[delta(2, 0)],
            "legacy":{"id":"earlier", "rows":[delta(3, 0)]}
        });
        fs::write(
            dir.path().join("pending_traffic.json"),
            serde_json::to_vec(&old)?,
        )?;
        let mut store = Store::open(dir.path())?;
        assert_eq!(store.legacy_report_id(), Some("earlier"));
        let (id, batch) = store.seal()?;
        assert_ne!(id, "ambiguous");
        assert_eq!(batch, &[delta(2, 0)]);
        let archive = fs::read_dir(dir.path().join("rejected_traffic"))?
            .next()
            .unwrap()?;
        let record: serde_json::Value = serde_json::from_slice(&fs::read(archive.path())?)?;
        assert_eq!(record["report_id"], "ambiguous");
        assert_eq!(record["traffic"], old["traffic"]);
        Ok(())
    }
}
