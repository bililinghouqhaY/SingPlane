use crate::{storage::Store, store::ActivityState};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{File, Metadata, OpenOptions},
    io::{self, Read, Seek, SeekFrom},
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};

const MAX_ENTRIES: usize = 512;
const READ_LIMIT: u64 = 2 * 1024 * 1024;
const LOG_LIMIT: u64 = 4 * 1024 * 1024;
const MAX_LINE: usize = 8192;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ActiveClientObservation {
    pub uid: String,
    pub tag_suffix: String,
    pub ip_prefix: String,
    pub ip_masked: String,
    pub ip_hash: String,
    pub conn_count: u64,
    pub seen_at: i64,
}

/// Returns the masked display address and canonical network prefix, in that order.
pub fn mask_and_prefix_ip(ip: IpAddr) -> (String, String) {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            (format!("{a}.{b}.{c}.*"), format!("{a}.{b}.{c}.0/24"))
        }
        IpAddr::V6(v6) => {
            let [a, b, c, ..] = v6.segments();
            let network = Ipv6Addr::new(a, b, c, 0, 0, 0, 0, 0);
            (format!("{a:x}:{b:x}:{c:x}::*"), format!("{network}/48"))
        }
    }
}

struct LogLine<'a> {
    inbound: &'a str,
    id: Option<u32>,
    message: &'a str,
}

impl<'a> LogLine<'a> {
    fn parse(line: &'a str) -> Option<Self> {
        let (prefix, tagged) = line.trim_end_matches(['\r', '\n']).split_once("inbound/")?;
        let (inbound, message) = tagged.split_once("]: ")?;
        let (protocol, tag) = inbound.split_once('[')?;
        if !matches!(protocol, "vless" | "hysteria2" | "anytls") || tag.is_empty() {
            return None;
        }
        // File output is uncolored. The optional connection context is [decimal-id elapsed].
        let mut header = prefix.trim_end();
        let mut id = None;
        if let Some((level, context)) = header.rsplit_once(" [") {
            let (number, _) = context.strip_suffix(']')?.split_once(' ')?;
            id = Some(number.parse().ok()?);
            header = level.trim_end();
        }
        if let Some(level) = header.split_ascii_whitespace().last() {
            if level != "INFO"
                && level != "..."
                && !level
                    .strip_prefix("INFO[")
                    .and_then(|elapsed| elapsed.strip_suffix(']'))
                    .is_some_and(|elapsed| elapsed.parse::<u64>().is_ok())
            {
                return None;
            }
        }
        Some(Self {
            inbound,
            id,
            message,
        })
    }
}

fn username(message: &str) -> Option<(&str, &str, &str)> {
    let (name, message) = message.strip_prefix('[')?.split_once("] ")?;
    let (uid, suffix) = name.split_once('#').unwrap_or((name, "direct"));
    let valid = |s: &str| {
        !s.is_empty()
            && !s.contains(['#', '>'])
            && !s.chars().any(char::is_control)
            && s.chars().count() <= 64
    };
    (valid(uid) && valid(suffix)).then_some((uid, suffix, message))
}

fn source_ip(message: &str) -> Option<IpAddr> {
    let address = message
        .strip_prefix("inbound connection from ")
        .or_else(|| message.strip_prefix("inbound packet connection from "))?;
    Some(address.parse::<SocketAddr>().ok()?.ip().to_canonical())
}

#[cfg(test)]
fn parse_singbox_connection_line(line: &str) -> Option<(String, String, IpAddr)> {
    let line = LogLine::parse(line)?;
    let (uid, suffix, message) = username(line.message)?;
    let ip = source_ip(message)?;
    (!ip.is_loopback()).then(|| (uid.into(), suffix.into(), ip))
}

// The log can be replaced by its service account. Never follow links, block on a
// FIFO, or change permissions/length through a hard link to a different file.
pub(crate) fn open_log(path: &Path, options: &mut OpenOptions) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(io::Error::other("invalid access log link count"));
        }
    }
    if !meta.is_file() {
        return Err(io::Error::other("access log must be a regular file"));
    }
    Ok(file)
}

#[cfg(unix)]
pub(crate) type FileId = (u64, u64);
#[cfg(unix)]
fn file_id(meta: &Metadata) -> FileId {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
pub(crate) type FileId = Option<std::time::SystemTime>;
#[cfg(not(unix))]
fn file_id(meta: &Metadata) -> FileId {
    meta.created().ok()
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Diagnostics {
    skipped_bytes: u64,
    truncations: u64,
    map_full: u64,
}

impl ActivityState {
    pub fn at_end(path: &Path, meta: &Metadata) -> Self {
        Self {
            path: Some(path.to_owned()),
            file_id: Some(file_id(meta)),
            offset: meta.len(),
            ..Default::default()
        }
    }
}

struct Source {
    ip: IpAddr,
    seen: i64,
    authenticated: bool,
}

pub struct ActivityTracker {
    log_path: Option<PathBuf>,
    saved: ActivityState,
    desired_tracking: Option<bool>,
    diagnostics: Diagnostics,
    hash_salt: String,
    file_id: Option<FileId>,
    offset: u64,
    last_size: u64,
    partial: Vec<u8>,
    skip_line: bool,
    // v1.12+ also logs the source and authenticated user on separate INFO records.
    sources: HashMap<(u32, String), Source>,
    pending: HashMap<(String, String, String), ActiveClientObservation>,
}

impl ActivityTracker {
    pub fn load(store: &Store) -> Self {
        let saved = store.activity_state().unwrap_or_else(|error| {
            eprintln!("singplane-agent: read activity cursor: {error:#}");
            ActivityState::default()
        });
        Self::new(saved, String::new())
    }

    pub fn new(saved: ActivityState, hash_salt: String) -> Self {
        Self {
            log_path: saved.path.clone(),
            file_id: saved.file_id,
            offset: saved.offset,
            last_size: saved.offset,
            skip_line: saved.skip_line,
            desired_tracking: saved.desired_tracking,
            saved,
            diagnostics: Diagnostics::default(),
            hash_salt: if hash_salt.is_empty() {
                uuid::Uuid::new_v4().to_string()
            } else {
                hash_salt
            },
            partial: Vec::new(),
            sources: HashMap::new(),
            pending: HashMap::new(),
        }
    }

    pub fn set_policy(&mut self, enabled: bool) {
        self.desired_tracking = Some(enabled);
        if !enabled {
            self.set_path(None);
        }
    }

    pub fn set_path(&mut self, path: Option<PathBuf>) {
        let path = path.filter(|_| self.desired_tracking != Some(false));
        if self.log_path == path {
            return;
        }
        let meta = path.as_ref().and_then(|p| {
            open_log(p, OpenOptions::new().read(true))
                .ok()?
                .metadata()
                .ok()
        });
        self.activate(ActivityState {
            path,
            file_id: meta.as_ref().map(file_id),
            offset: meta.map_or(0, |m| m.len()),
            ..Default::default()
        });
    }

    pub fn activate(&mut self, start: ActivityState) {
        if self.log_path == start.path {
            return;
        }
        self.partial.clear();
        self.pending.clear();
        self.sources.clear();
        self.skip_line = false;
        self.file_id = start.file_id;
        self.offset = start.offset;
        self.last_size = self.offset;
        self.log_path = start.path;
    }

    pub fn checkpoint(&mut self, store: &Store) {
        let state = ActivityState {
            path: self.log_path.clone(),
            file_id: self.file_id,
            // Resume at the beginning of any unterminated record after restart.
            offset: self.offset.saturating_sub(self.partial.len() as u64),
            skip_line: self.skip_line,
            desired_tracking: self.desired_tracking,
        };
        if state != self.saved {
            match store.save_activity_state(&state) {
                Ok(()) => self.saved = state,
                Err(error) => eprintln!("singplane-agent: save activity cursor: {error:#}"),
            }
        }
    }

    fn merge(&mut self, mut obs: ActiveClientObservation) {
        let key = (
            obs.uid.clone(),
            obs.tag_suffix.clone(),
            obs.ip_prefix.clone(),
        );
        if let Some(old) = self.pending.get_mut(&key) {
            let total = old.conn_count.saturating_add(obs.conn_count);
            if obs.seen_at >= old.seen_at {
                obs.conn_count = total;
                *old = obs;
            } else {
                old.conn_count = total;
            }
        } else if self.pending.len() < MAX_ENTRIES {
            self.pending.insert(key, obs);
        } else {
            self.diagnostics.map_full += 1;
        }
    }

    pub fn restore_pending(&mut self, obs: Vec<ActiveClientObservation>) {
        for row in obs {
            self.merge(row);
        }
    }

    fn remember_source(&mut self, line: &LogLine, ip: IpAddr, now: i64, authenticated: bool) {
        let Some(id) = line.id else {
            return;
        };
        let key = (id, line.inbound.to_owned());
        self.sources.remove(&key);
        if ip.is_loopback() {
            return;
        }
        if self.sources.len() < MAX_ENTRIES {
            self.sources.insert(
                key,
                Source {
                    ip,
                    seen: now,
                    authenticated,
                },
            );
        } else {
            self.diagnostics.map_full += 1;
        }
    }

    fn record_line(&mut self, text: &str, now: i64) {
        let Some(line) = LogLine::parse(text) else {
            return;
        };
        if let Some(ip) = source_ip(line.message) {
            self.remember_source(&line, ip, now, false);
            return;
        }
        let Some((uid, suffix, message)) = username(line.message) else {
            return;
        };
        let ip = if let Some(ip) = source_ip(message) {
            if line.inbound.starts_with("anytls[") {
                self.remember_source(&line, ip, now, true);
            }
            ip
        } else if message.starts_with("inbound connection to ")
            || message.starts_with("inbound packet connection to ")
            || message == "inbound packet addr connection"
        {
            let Some(id) = line.id else { return };
            let key = (id, line.inbound.to_owned());
            let Some(source) = self.sources.get_mut(&key) else {
                return;
            };
            let ip = source.ip;
            if line.inbound.starts_with("anytls[") {
                source.authenticated = true;
                source.seen = now;
            } else {
                self.sources.remove(&key);
            }
            ip
        } else {
            return;
        };
        if ip.is_loopback() {
            return;
        }
        let (ip_masked, ip_prefix) = mask_and_prefix_ip(ip);
        let digest = Sha256::digest(format!("{}:{ip}", self.hash_salt));
        self.merge(ActiveClientObservation {
            uid: uid.to_owned(),
            tag_suffix: suffix.to_owned(),
            ip_prefix,
            ip_masked,
            ip_hash: format!("{:x}", base16ct::HexDisplay(&digest[..16])),
            conn_count: 1,
            seen_at: now,
        });
    }

    fn consume(&mut self, chunk: &[u8], now: i64) {
        for part in chunk.split_inclusive(|byte| *byte == b'\n') {
            if self.partial.len() + part.len() > MAX_LINE {
                self.partial.clear();
                self.skip_line = true;
            }
            if !self.skip_line {
                self.partial.extend_from_slice(part);
            }
            if part.ends_with(b"\n") {
                let mut bytes = std::mem::take(&mut self.partial);
                if let Ok(line) = std::str::from_utf8(&bytes) {
                    self.record_line(line, now);
                }
                bytes.clear();
                self.partial = bytes;
                self.skip_line = false;
            }
        }
    }

    fn drain_log(&mut self, now: i64) -> io::Result<()> {
        let Some(path) = self.log_path.clone() else {
            return Ok(());
        };
        let mut file = open_log(&path, OpenOptions::new().read(true))?;
        let meta = file.metadata()?;
        let id = file_id(&meta);
        let length = meta.len();
        if self.file_id != Some(id) || length < self.last_size {
            self.file_id = Some(id);
            self.offset = 0;
            self.partial.clear();
            self.skip_line = false;
            self.sources.clear();
        }
        self.last_size = length;
        if length > LOG_LIMIT && length - self.offset > READ_LIMIT {
            // Under overload retain the newest complete lines within this tick's budget.
            self.diagnostics.skipped_bytes += length - READ_LIMIT - self.offset;
            self.offset = length - READ_LIMIT;
            self.partial.clear();
            self.skip_line = true;
            self.sources.clear();
        }
        file.seek(SeekFrom::Start(self.offset))?;
        let mut reader = file.take((length - self.offset).min(READ_LIMIT));
        let mut chunk = [0; 16384];
        loop {
            let n = reader.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            self.offset += n as u64;
            self.consume(&chunk[..n], now);
        }
        if length > LOG_LIMIT && self.offset == length {
            // Opening with O_TRUNC could destroy the replacement before checking its inode.
            let writer = open_log(&path, OpenOptions::new().write(true))?;
            let current = writer.metadata()?;
            if file_id(&current) == id && current.len() >= length {
                writer.set_len(0)?;
                self.diagnostics.truncations += 1;
                self.diagnostics.skipped_bytes += current.len() - length;
                self.offset = 0;
                self.last_size = 0;
                if current.len() != length {
                    // Concurrent appends beyond our snapshot were shed with the burst.
                    self.partial.clear();
                    self.skip_line = false;
                    self.sources.clear();
                }
            }
        }
        Ok(())
    }

    pub fn poll(&mut self, now: i64) -> Vec<ActiveClientObservation> {
        if self.log_path.is_none() {
            self.pending.clear();
            return Vec::new();
        }
        self.sources.retain(|_, source| {
            let ttl = if source.authenticated { 15 * 60 } else { 120 };
            now.saturating_sub(source.seen) <= ttl
        });
        if let Err(error) = self.drain_log(now) {
            if error.kind() != io::ErrorKind::NotFound {
                eprintln!("singplane-agent: polling sing-box access log: {error}");
            }
        }
        if self.diagnostics != Diagnostics::default() {
            eprintln!(
                "singplane-agent: sing-box activity log: {:?}",
                std::mem::take(&mut self.diagnostics)
            );
        }
        self.pending.drain().map(|(_, row)| row).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Write};

    fn line(user: &str, endpoint: &str) -> String {
        format!("+0000 2026-12-05 12:00:00 INFO [123 0ms] inbound/vless[test]: [{user}] inbound connection from {endpoint}\n")
    }

    fn tracker(dir: &tempfile::TempDir) -> ActivityTracker {
        ActivityTracker::new(
            ActivityState {
                path: Some(dir.path().join("access.log")),
                ..Default::default()
            },
            "salt".into(),
        )
    }

    fn append(path: &Path, bytes: impl AsRef<[u8]>) -> io::Result<()> {
        OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)?
            .write_all(bytes.as_ref())
    }

    #[test]
    fn masks_and_normalizes_addresses() {
        for (ip, masked, prefix) in [
            ("203.0.113.42", "203.0.113.*", "203.0.113.0/24"),
            ("::ffff:cb00:712a", "203.0.113.*", "203.0.113.0/24"),
            (
                "2001:0db8:ABCD:ffff::1",
                "2001:db8:abcd::*",
                "2001:db8:abcd::/48",
            ),
            ("2001::1", "2001:0:0::*", "2001::/48"),
        ] {
            assert_eq!(
                mask_and_prefix_ip(ip.parse().unwrap()),
                (masked.into(), prefix.into())
            );
        }
    }

    #[test]
    fn parses_all_inbounds_and_legacy_names() {
        for (text, suffix, ip) in [
            ("... inbound/vless[in-jp1-direct]: [uABC#direct] inbound connection from 203.0.113.42:54321", "direct", "203.0.113.42"),
            ("INFO[0001] [55 0ms] inbound/hysteria2[in-jp1-hy2]: [uABC#hy2] inbound packet connection from [2001:db8:abcd::1]:54321", "hy2", "2001:db8:abcd::1"),
            ("INFO inbound/anytls[in-jp1-anytls]: [uABC#anytls] inbound connection from 203.0.113.42:12345", "anytls", "203.0.113.42"),
            ("inbound/vless[in]: [uABC] inbound connection from [::ffff:203.0.113.42]:1", "direct", "203.0.113.42"),
        ] {
            assert_eq!(parse_singbox_connection_line(text), Some(("uABC".into(), suffix.into(), ip.parse().unwrap())));
        }
    }

    #[test]
    fn rejects_loopback_invalid_names_destinations_and_errors() {
        for peer in [
            "127.2.3.4:99",
            "[::1]:99",
            "[::ffff:127.0.0.1]:99",
            "example.org:443",
        ] {
            assert_eq!(parse_singbox_connection_line(&line("alice", peer)), None);
        }
        for name in [
            "",
            "user#",
            "#tag",
            "u#s#extra",
            "u>id",
            "u#t>ag",
            "user\ntag",
            &"x".repeat(65),
            &format!("u#{}", "x".repeat(65)),
        ] {
            assert_eq!(
                parse_singbox_connection_line(&line(name, "203.0.113.1:99")),
                None
            );
        }
        assert!(parse_singbox_connection_line(&line(&"字".repeat(64), "203.0.113.1:99")).is_some());
        let valid = line("user", "203.0.113.1:99");
        for invalid in [
            valid.replace(" from ", " to "),
            valid.replace("vless[", "mixed["),
            valid.replace("INFO ", "WARN "),
            valid.replace("[user] ", ""),
        ] {
            assert_eq!(parse_singbox_connection_line(&invalid), None);
        }
    }

    #[test]
    fn tails_incrementally_and_restores_prefix_counts() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut tracker = tracker(&dir);
        assert!(tracker.poll(5).is_empty());
        let first = line("alice", "[::ffff:203.0.113.42]:40000");
        append(
            tracker.log_path.as_ref().unwrap(),
            &first[..first.len() - 1],
        )?;
        assert!(tracker.poll(6).is_empty());
        append(tracker.log_path.as_ref().unwrap(), b"\n")?;
        let rows = tracker.poll(7);
        assert_eq!(rows.len(), 1);
        let obs = &rows[0];
        assert_eq!(obs.ip_prefix, "203.0.113.0/24");
        assert_eq!(obs.ip_masked, "203.0.113.*");
        let digest = Sha256::digest(b"salt:203.0.113.42");
        assert_eq!(
            obs.ip_hash,
            format!("{:x}", base16ct::HexDisplay(&digest[..16]))
        );
        assert!(!serde_json::to_string(obs)?.contains("203.0.113.42"));
        assert!(tracker.poll(8).is_empty());
        tracker.restore_pending(rows);
        append(
            tracker.log_path.as_ref().unwrap(),
            line("alice#direct", "203.0.113.53:50000"),
        )?;
        append(
            tracker.log_path.as_ref().unwrap(),
            line("alice", "[::1]:99"),
        )?;
        let rows = tracker.poll(9);
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].seen_at, rows[0].conn_count), (9, 2));
        let digest = Sha256::digest(b"salt:203.0.113.53");
        assert_eq!(
            rows[0].ip_hash,
            format!("{:x}", base16ct::HexDisplay(&digest[..16]))
        );
        // A failed sync may be retried while the file is unavailable.
        tracker.restore_pending(rows.clone());
        fs::remove_file(tracker.log_path.as_ref().unwrap())?;
        assert_eq!(tracker.poll(10), rows);
        Ok(())
    }

    #[test]
    fn pairs_interleaved_authenticated_records_across_ticks() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut tracker = tracker(&dir);
        append(tracker.log_path.as_ref().unwrap(), "INFO [7 0ms] inbound/vless[v]: inbound connection from 203.0.113.7:5000\nINFO [8 0ms] inbound/hysteria2[h]: inbound packet connection from [2001:db8:1234::7]:5555\nINFO [9 0ms] inbound/anytls[a]: inbound connection from 198.51.100.9:9000\n")?;
        assert!(tracker.poll(10).is_empty());
        append(tracker.log_path.as_ref().unwrap(), "INFO [7 1ms] inbound/anytls[a]: [wrong] inbound connection to 192.0.2.12:80\nINFO [8 5ms] inbound/hysteria2[h]: [bob#hy2] inbound packet connection to 192.0.2.1:53\nINFO [7 2ms] inbound/vless[v]: [alice] inbound connection to website.test:443\nINFO [9 2ms] inbound/anytls[a]: [carol] inbound connection to 192.0.2.1:443\n")?;
        let mut rows = tracker.poll(11);
        rows.sort_by(|a, b| a.uid.cmp(&b.uid));
        let pairs: Vec<_> = rows
            .iter()
            .map(|r| (r.uid.as_str(), r.ip_prefix.as_str()))
            .collect();
        assert_eq!(
            pairs,
            [
                ("alice", "203.0.113.0/24"),
                ("bob", "2001:db8:1234::/48"),
                ("carol", "198.51.100.0/24")
            ]
        );
        Ok(())
    }

    #[test]
    fn anytls_streams_refresh_authenticated_source_until_idle_timeout() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut tracker = tracker(&dir);
        let path = dir.path().join("access.log");
        let stream =
            "INFO [9 2ms] inbound/anytls[a]: [carol] inbound connection to example.test:443\n";
        append(
            &path,
            "INFO [9 0ms] inbound/anytls[a]: inbound connection from 198.51.100.9:9000\n",
        )?;
        for now in [1, 850, 1700] {
            append(&path, stream)?;
            let report = tracker.poll(now);
            assert_eq!(report.len(), 1);
            assert_eq!(
                (&*report[0].ip_prefix, report[0].seen_at),
                ("198.51.100.0/24", now)
            );
        }
        append(&path, stream)?;
        assert!(tracker.poll(2601).is_empty());
        Ok(())
    }

    #[test]
    fn restart_resumes_partial_record_and_disable_discards_pending_history() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("access.log");
        let store = Store::open(dir.path())?;
        store.set_text("activity_cursor.json", "{}")?;
        let mut tracker = ActivityTracker::load(&store);
        append(&path, line("stale", "203.0.113.1:9"))?;
        tracker.set_path(Some(path.clone()));
        append(&path, line("first", "203.0.113.1:9"))?;
        let second = line("second", "203.0.113.2:9");
        append(&path, &second[..20])?;
        assert_eq!(tracker.poll(1)[0].uid, "first");
        tracker.checkpoint(&store);
        let saved = store.activity_state()?;
        assert_eq!(saved.path.as_ref(), Some(&path));
        assert!(saved.file_id.is_some());
        assert_eq!(saved.offset, fs::metadata(&path)?.len() - 20);
        drop(store);
        let store = Store::open(dir.path())?;
        let mut tracker = ActivityTracker::load(&store);
        tracker.set_path(Some(path.clone()));
        append(&path, &second[20..])?;
        let rows = tracker.poll(2);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].uid, "second");
        tracker.restore_pending(rows);
        tracker.set_policy(false);
        tracker.checkpoint(&store);
        File::create(&path)?.set_len(LOG_LIMIT + 1)?;
        tracker.set_path(Some(path.clone()));
        assert!(tracker.poll(3).is_empty());
        assert_eq!(fs::metadata(&path)?.len(), LOG_LIMIT + 1);
        let mut tracker = ActivityTracker::load(&store);
        tracker.set_path(Some(path.clone()));
        assert!(tracker.poll(4).is_empty());
        assert_eq!(fs::metadata(&path)?.len(), LOG_LIMIT + 1);
        tracker.set_policy(true);
        let new_path = dir.path().join("other.log");
        tracker.set_path(Some(new_path.clone()));
        append(&new_path, line("new-path", "203.0.113.3:8"))?;
        assert_eq!(tracker.poll(5)[0].uid, "new-path");
        tracker.checkpoint(&store);
        assert_eq!(store.activity_state()?.path, Some(new_path));
        Ok(())
    }

    #[test]
    fn bounds_and_expires_unmatched_source_records() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut tracker = tracker(&dir);
        let mut file = File::create(tracker.log_path.as_ref().unwrap())?;
        for id in 0..600 {
            writeln!(
                file,
                "INFO [{id} 0ms] inbound/anytls[a]: inbound connection from 203.0.113.1:9999"
            )?;
        }
        tracker.drain_log(1)?;
        assert_eq!(tracker.diagnostics.map_full, 600 - MAX_ENTRIES as u64);
        assert!(tracker.poll(1).is_empty());
        assert_eq!(tracker.sources.len(), MAX_ENTRIES);
        writeln!(
            file,
            "INFO [1 0ms] inbound/anytls[a]: [old] inbound connection to example.org:443"
        )?;
        assert!(tracker.poll(122).is_empty());
        assert!(tracker.sources.is_empty());
        Ok(())
    }

    #[test]
    fn independent_random_salts_produce_distinct_hashes() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("access.log");
        fs::write(&path, line("user", "203.0.113.1:9"))?;
        let first = ActivityTracker::new(
            ActivityState {
                path: Some(path.clone()),
                ..Default::default()
            },
            String::new(),
        )
        .poll(1);
        let second = ActivityTracker::new(
            ActivityState {
                path: Some(path),
                ..Default::default()
            },
            String::new(),
        )
        .poll(1);
        assert_ne!(first[0].ip_hash, second[0].ip_hash);
        assert_eq!(first[0].ip_hash.len(), 32);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn linked_log_targets_are_neither_read_nor_truncated() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut tracker = tracker(&dir);
        let target = dir.path().join("other");
        File::create(&target)?.set_len(LOG_LIMIT + 1)?;
        std::os::unix::fs::symlink(&target, tracker.log_path.as_ref().unwrap())?;
        assert!(tracker.drain_log(1).is_err());
        fs::remove_file(tracker.log_path.as_ref().unwrap())?;
        fs::hard_link(&target, tracker.log_path.as_ref().unwrap())?;
        assert!(tracker.drain_log(2).is_err());
        assert_eq!(fs::metadata(target)?.len(), LOG_LIMIT + 1);
        Ok(())
    }

    #[test]
    fn rotation_and_external_truncation_reset_partial_records() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut tracker = tracker(&dir);
        append(
            tracker.log_path.as_ref().unwrap(),
            line("old", "203.0.113.1:9"),
        )?;
        append(tracker.log_path.as_ref().unwrap(), "INFO [5 ")?;
        assert_eq!(tracker.poll(1)[0].uid, "old");
        fs::rename(
            tracker.log_path.as_ref().unwrap(),
            dir.path().join("rotated"),
        )?;
        append(
            tracker.log_path.as_ref().unwrap(),
            line("replacement-with-longer-name", "203.0.113.2:9"),
        )?;
        assert_eq!(tracker.poll(2)[0].uid, "replacement-with-longer-name");
        fs::write(
            tracker.log_path.as_ref().unwrap(),
            line("new", "203.0.113.3:9"),
        )?;
        assert_eq!(tracker.poll(3)[0].uid, "new");
        assert!(tracker.poll(4).is_empty());
        Ok(())
    }

    #[test]
    fn limits_bytes_per_poll_and_recovers_from_overlong_or_invalid_lines() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut tracker = tracker(&dir);
        let valid = line("alice", "203.0.113.1:9");
        let mut bytes = vec![0xff; READ_LIMIT as usize - 12];
        bytes.push(b'\n');
        bytes.extend_from_slice(valid.as_bytes());
        fs::write(tracker.log_path.as_ref().unwrap(), bytes)?;
        assert!(tracker.poll(1).is_empty());
        assert_eq!(tracker.offset, READ_LIMIT);
        assert_eq!(tracker.poll(2)[0].uid, "alice");
        Ok(())
    }

    #[test]
    fn oversized_log_is_drained_and_truncated_on_the_open_inode() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut tracker = tracker(&dir);
        let mut writer = OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(tracker.log_path.as_ref().unwrap())?;
        writer.set_len(LOG_LIMIT)?;
        assert!(tracker.poll(1).is_empty());
        assert_eq!(writer.metadata()?.len(), LOG_LIMIT);
        writeln!(writer)?;
        writer.write_all(line("alice", "203.0.113.1:9").as_bytes())?;
        let skipped = writer.metadata()?.len() - tracker.offset - READ_LIMIT;
        tracker.drain_log(2)?;
        assert_eq!(tracker.diagnostics.truncations, 1);
        assert_eq!(tracker.diagnostics.skipped_bytes, skipped);
        assert_eq!(tracker.poll(2)[0].uid, "alice");
        assert_eq!(writer.metadata()?.len(), 0);
        writer.write_all(line("bob", "203.0.113.2:9").as_bytes())?;
        assert_eq!(tracker.poll(3)[0].uid, "bob");
        Ok(())
    }

    #[test]
    fn caps_observations_and_retries_at_512_but_keeps_counting_existing_keys() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut tracker = tracker(&dir);
        let mut log = String::new();
        for n in 0..600 {
            log.push_str(&line(&format!("user{n}"), "203.0.113.1:9"));
        }
        log.push_str(&line("user0", "203.0.113.1:9"));
        fs::write(tracker.log_path.as_ref().unwrap(), log)?;
        let rows = tracker.poll(5);
        assert_eq!(rows.len(), MAX_ENTRIES);
        assert_eq!(
            rows.iter().find(|r| r.uid == "user0").unwrap().conn_count,
            2
        );
        tracker.restore_pending(rows.clone());
        let mut older = rows[0].clone();
        older.seen_at = 2;
        older.conn_count = u64::MAX;
        older.ip_hash = "old".into();
        let mut overflow = older.clone();
        overflow.uid = "overflow".into();
        tracker.restore_pending(vec![overflow, older]);
        let retried = tracker.poll(8);
        assert_eq!(retried.len(), MAX_ENTRIES);
        let merged = retried.iter().find(|r| r.uid == rows[0].uid).unwrap();
        assert_eq!(merged.seen_at, 5);
        assert_eq!(merged.ip_hash, rows[0].ip_hash);
        assert_eq!(merged.conn_count, u64::MAX);
        Ok(())
    }
}
