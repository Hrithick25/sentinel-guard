//! # sentinel-ledger
//!
//! An append-only JSON-lines audit log in which every record carries an HMAC-SHA256 over
//! the previous record's hash and its own content:
//!
//! ```text
//! hash[n] = HMAC(key, hash[n-1] ‖ seq ‖ ts ‖ body)
//! ```
//!
//! Editing, deleting, reordering or inserting a record breaks the chain, and without the
//! key the chain cannot be recomputed (threat model TM-T3). Several proxy processes (one per
//! MCP server) append to the same file; an exclusive OS file lock serialises them.
//!
//! The chain alone cannot show that records are missing from the *end*. Each append
//! therefore also writes the newest sequence and hash to a head file, which `verify`
//! compares. By default it sits next to the log, where whoever can edit one can edit both:
//! set `SENTINEL_AUDIT_HEAD` to a path under separate control for real protection.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Bodies larger than this are shortened so the tail read always finds a whole record.
pub const MAX_RECORD_BYTES: usize = 48 * 1024;
const TAIL_READ: u64 = 64 * 1024;

#[derive(Debug)]
pub enum LedgerError {
    Io(std::io::Error),
    Corrupt(String),
    TooLarge(usize),
    Key(String),
}

impl std::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "ledger I/O error: {e}"),
            Self::Corrupt(m) => write!(f, "ledger is corrupt: {m}"),
            Self::TooLarge(n) => write!(f, "ledger record of {n} bytes exceeds {MAX_RECORD_BYTES}"),
            Self::Key(m) => write!(f, "ledger key error: {m}"),
        }
    }
}

impl std::error::Error for LedgerError {}

impl From<std::io::Error> for LedgerError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, LedgerError>;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub seq: u64,
    pub ts_ms: u64,
    pub prev: String,
    pub hash: String,
    pub body: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub records: u64,
    pub head: Option<String>,
    /// First problem found, with the line it was on.
    pub error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Head {
    seq: u64,
    hash: String,
}

pub struct Ledger {
    path: PathBuf,
    head_path: PathBuf,
    key: Vec<u8>,
    tail: Mutex<Option<Tail>>,
}

/// The open log and its last record as of `len` bytes. Reopening and rereading a file that
/// was just written costs tens of milliseconds under a virus scanner.
struct Tail {
    file: File,
    head: File,
    len: u64,
    last: Option<(u64, String)>,
}

/// Shorten long strings and lists, so an oversized field cannot suppress its own record.
fn shorten(value: &mut Value, max_chars: usize, max_items: usize) {
    match value {
        Value::String(s) => {
            if let Some((i, _)) = s.char_indices().nth(max_chars) {
                let total = s.len();
                s.truncate(i);
                s.push_str(&format!("… [{total} bytes]"));
            }
        }
        Value::Array(items) => {
            items.truncate(max_items);
            items
                .iter_mut()
                .for_each(|v| shorten(v, max_chars, max_items));
        }
        Value::Object(map) => map
            .values_mut()
            .for_each(|v| shorten(v, max_chars, max_items)),
        _ => {}
    }
}

impl Ledger {
    pub fn open(path: impl Into<PathBuf>, key: Vec<u8>) -> Result<Self> {
        if key.len() < 32 {
            return Err(LedgerError::Key("key must be at least 32 bytes".into()));
        }
        let path = path.into();
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let head_path = std::env::var_os("SENTINEL_AUDIT_HEAD")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| path.with_extension("head"));
        Ok(Self {
            path,
            head_path,
            key,
            tail: Mutex::new(None),
        })
    }

    /// Keep the head file somewhere else.
    pub fn with_head_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.head_path = path.into();
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn mac(&self, prev: &str, seq: u64, ts_ms: u64, body: &Value) -> Result<String> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.key)
            .map_err(|e| LedgerError::Key(e.to_string()))?;
        mac.update(prev.as_bytes());
        mac.update(format!("\n{seq}\n{ts_ms}\n").as_bytes());
        mac.update(body.to_string().as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    /// Append one record. Safe across processes.
    pub fn append(&self, mut body: Value) -> Result<Record> {
        for (chars, items) in [(1024, 64), (128, 16)] {
            if body.to_string().len() <= MAX_RECORD_BYTES {
                break;
            }
            shorten(&mut body, chars, items);
            if let Some(o) = body.as_object_mut() {
                o.insert("shortened".into(), Value::Bool(true));
            }
        }
        let size = body.to_string().len();
        if size > MAX_RECORD_BYTES {
            return Err(LedgerError::TooLarge(size));
        }
        let mut guard = self.tail.lock().unwrap_or_else(PoisonError::into_inner);
        // Reopen if the log was moved, deleted or replaced behind the open handle.
        let mut current = match guard.take() {
            Some(t)
                if fs::metadata(&self.path).ok().map(|m| m.len())
                    == Some(t.file.metadata()?.len())
                    && self.head_path.exists() =>
            {
                t
            }
            _ => {
                let file = OpenOptions::new()
                    .create(true)
                    .read(true)
                    .append(true)
                    .open(&self.path)?;
                restrict_permissions(&self.path);
                Tail {
                    file,
                    head: OpenOptions::new()
                        .create(true)
                        .truncate(false)
                        .write(true)
                        .open(&self.head_path)?,
                    len: u64::MAX,
                    last: None,
                }
            }
        };
        current.file.lock()?;
        let result = (|| {
            let Tail {
                file,
                head: head_file,
                len,
                last,
            } = &mut current;
            // Another process appended since: read its last record.
            if file.metadata()?.len() != *len {
                *last = last_record(file)?.map(|r| (r.seq, r.hash));
            }
            let (prev, seq) = match last.take() {
                Some((seq, hash)) => (hash, seq + 1),
                None => (GENESIS.to_owned(), 0),
            };
            let ts_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or_default();
            let hash = self.mac(&prev, seq, ts_ms, &body)?;
            let record = Record {
                seq,
                ts_ms,
                prev,
                hash,
                body,
            };
            let mut line =
                serde_json::to_string(&record).map_err(|e| LedgerError::Corrupt(e.to_string()))?;
            line.push('\n');
            file.write_all(line.as_bytes())?;
            file.flush()?;
            *len = file.metadata()?.len();
            *last = Some((record.seq, record.hash.clone()));
            let head = Head {
                seq: record.seq,
                hash: record.hash.clone(),
            };
            let head =
                serde_json::to_string(&head).map_err(|e| LedgerError::Corrupt(e.to_string()))?;
            head_file.set_len(0)?;
            head_file.seek(SeekFrom::Start(0))?;
            head_file.write_all(head.as_bytes())?;
            Ok(record)
        })();
        let _ = current.file.unlock();
        // After an error the cached tail cannot be trusted; the next append rereads it.
        if result.is_ok() {
            *guard = Some(current);
        }
        result
    }

    pub fn records(&self) -> Result<Vec<Record>> {
        let file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::new();
        for (i, line) in BufReader::new(file).lines().enumerate() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            out.push(
                serde_json::from_str(&line)
                    .map_err(|e| LedgerError::Corrupt(format!("line {}: {e}", i + 1)))?,
            );
        }
        Ok(out)
    }

    /// Recompute the whole chain.
    pub fn verify(&self) -> Result<VerifyReport> {
        let records = match self.records() {
            Ok(r) => r,
            Err(LedgerError::Corrupt(m)) => {
                return Ok(VerifyReport {
                    ok: false,
                    records: 0,
                    head: None,
                    error: Some(m),
                })
            }
            Err(e) => return Err(e),
        };
        let mut prev = GENESIS.to_owned();
        for (i, r) in records.iter().enumerate() {
            let problem = if r.seq != i as u64 {
                Some(format!(
                    "record {} has sequence {} (expected {i})",
                    i + 1,
                    r.seq
                ))
            } else if r.prev != prev {
                Some(format!(
                    "record {} does not follow the previous record",
                    i + 1
                ))
            } else if self.mac(&r.prev, r.seq, r.ts_ms, &r.body)? != r.hash {
                Some(format!("record {} was modified (HMAC mismatch)", i + 1))
            } else {
                None
            };
            if let Some(error) = problem {
                return Ok(VerifyReport {
                    ok: false,
                    records: records.len() as u64,
                    head: None,
                    error: Some(error),
                });
            }
            prev = r.hash.clone();
        }
        if let Some(error) = self.missing_tail(&records)? {
            return Ok(VerifyReport {
                ok: false,
                records: records.len() as u64,
                head: None,
                error: Some(error),
            });
        }
        Ok(VerifyReport {
            ok: true,
            records: records.len() as u64,
            head: records.last().map(|r| r.hash.clone()),
            error: None,
        })
    }

    /// Are records missing that the head file says were written? A log from before head
    /// files existed has none, which is fine.
    fn missing_tail(&self, records: &[Record]) -> Result<Option<String>> {
        let text = match fs::read_to_string(&self.head_path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let Ok(head) = serde_json::from_str::<Head>(&text) else {
            return Ok(Some("the head file is unreadable".into()));
        };
        let found = usize::try_from(head.seq)
            .ok()
            .and_then(|i| records.get(i))
            .is_some_and(|r| r.hash == head.hash);
        Ok((!found).then(|| {
            format!(
                "the newest records are missing: record {} was written but is not in the log",
                head.seq + 1
            )
        }))
    }

    /// Hash of the last record: export it elsewhere to detect tail truncation.
    pub fn head(&self) -> Result<Option<String>> {
        Ok(self.records()?.last().map(|r| r.hash.clone()))
    }
}

fn last_record(file: &mut File) -> Result<Option<Record>> {
    let len = file.seek(SeekFrom::End(0))?;
    if len == 0 {
        return Ok(None);
    }
    let start = len.saturating_sub(TAIL_READ);
    file.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let last = text
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| LedgerError::Corrupt("no complete record at end of file".into()))?;
    serde_json::from_str(last)
        .map(Some)
        .map_err(|e| LedgerError::Corrupt(format!("last record unreadable: {e}")))
}

/// Read the key at `path`, or create a new random 32-byte key there (hex-encoded).
pub fn load_or_create_key(path: &Path) -> Result<Vec<u8>> {
    match fs::read_to_string(path) {
        Ok(text) => hex::decode(text.trim())
            .map_err(|e| LedgerError::Key(format!("{}: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(dir) = path.parent() {
                fs::create_dir_all(dir)?;
            }
            let mut key = vec![0u8; 32];
            getrandom::getrandom(&mut key).map_err(|e| LedgerError::Key(e.to_string()))?;
            match OpenOptions::new().write(true).create_new(true).open(path) {
                Ok(mut f) => {
                    f.write_all(hex::encode(&key).as_bytes())?;
                    restrict_permissions(path);
                    Ok(key)
                }
                // Another process created it first: use theirs.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => load_or_create_key(path),
                Err(e) => Err(e.into()),
            }
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) {
    // Windows: the file inherits the per-user ACL of the profile directory it lives in.
    // Moving the key into DPAPI is tracked as threat-model item TM-T2.
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-ledger-test-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn chain_verifies_and_detects_tampering() {
        let dir = temp_dir("tamper");
        let ledger = Ledger::open(dir.join("audit.jsonl"), vec![7u8; 32]).unwrap();
        for i in 0..5 {
            ledger
                .append(json!({"event": i, "decision": "allow"}))
                .unwrap();
        }
        let report = ledger.verify().unwrap();
        assert!(report.ok, "{report:?}");
        assert_eq!(report.records, 5);

        let text = fs::read_to_string(ledger.path()).unwrap();
        fs::write(
            ledger.path(),
            text.replacen("\"decision\":\"allow\"", "\"decision\":\"deny\"", 1),
        )
        .unwrap();
        let report = ledger.verify().unwrap();
        assert!(!report.ok);
        assert!(report.error.unwrap().contains("record 1 was modified"));
    }

    #[test]
    fn deleting_a_middle_record_is_detected() {
        let dir = temp_dir("delete");
        let ledger = Ledger::open(dir.join("audit.jsonl"), vec![1u8; 32]).unwrap();
        for i in 0..4 {
            ledger.append(json!({"n": i})).unwrap();
        }
        let lines: Vec<String> = fs::read_to_string(ledger.path())
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        fs::write(
            ledger.path(),
            format!("{}\n{}\n{}\n", lines[0], lines[2], lines[3]),
        )
        .unwrap();
        assert!(!ledger.verify().unwrap().ok);
    }

    #[test]
    fn deleting_the_newest_records_is_detected() {
        let dir = temp_dir("tail");
        let ledger = Ledger::open(dir.join("audit.jsonl"), vec![1u8; 32]).unwrap();
        for i in 0..4 {
            ledger.append(json!({"n": i})).unwrap();
        }
        let text = fs::read_to_string(ledger.path()).unwrap();
        let kept: Vec<&str> = text.lines().take(2).collect();
        fs::write(ledger.path(), kept.join("\n") + "\n").unwrap();
        let report = ledger.verify().unwrap();
        assert!(!report.ok && report.error.unwrap().contains("newest records"));
        fs::write(ledger.path(), "").unwrap();
        assert!(!ledger.verify().unwrap().ok);
    }

    #[test]
    fn an_oversized_body_is_shortened_not_lost() {
        let dir = temp_dir("oversized");
        let ledger = Ledger::open(dir.join("audit.jsonl"), vec![1u8; 32]).unwrap();
        let findings = vec![json!({"tool": "é".repeat(60_000), "rule": "ARG-SHELL"}); 500];
        let r = ledger
            .append(json!({"decision": "hold", "findings": findings}))
            .unwrap();
        assert_eq!(r.body["decision"], "hold");
        assert_eq!(r.body["shortened"], true);
        ledger.append(json!({"n": 1})).unwrap();
        assert!(ledger.verify().unwrap().ok);
    }

    #[test]
    fn wrong_key_fails_verification() {
        let dir = temp_dir("key");
        let path = dir.join("audit.jsonl");
        Ledger::open(&path, vec![1u8; 32])
            .unwrap()
            .append(json!({"n": 1}))
            .unwrap();
        assert!(
            !Ledger::open(&path, vec![2u8; 32])
                .unwrap()
                .verify()
                .unwrap()
                .ok
        );
    }

    #[test]
    fn concurrent_writers_keep_one_chain() {
        let dir = temp_dir("concurrent");
        let path = dir.join("audit.jsonl");
        let handles: Vec<_> = (0..4)
            .map(|t| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let ledger = Ledger::open(path, vec![9u8; 32]).unwrap();
                    for i in 0..25 {
                        ledger.append(json!({"thread": t, "i": i})).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let report = Ledger::open(&path, vec![9u8; 32])
            .unwrap()
            .verify()
            .unwrap();
        assert!(report.ok, "{report:?}");
        assert_eq!(report.records, 100);
    }

    #[test]
    fn interleaved_writers_and_a_replaced_log_keep_a_valid_chain() {
        let dir = temp_dir("interleaved");
        let path = dir.join("audit.jsonl");
        let open = || Ledger::open(&path, vec![9u8; 32]).unwrap();
        let (a, b) = (open(), open());
        for i in 0..6 {
            a.append(json!({"a": i})).unwrap();
            b.append(json!({"b": i})).unwrap();
        }
        assert_eq!(a.verify().unwrap().records, 12);
        assert!(a.verify().unwrap().ok);
        fs::rename(&path, dir.join("old.jsonl")).unwrap();
        assert_eq!(a.append(json!({"a": "new"})).unwrap().seq, 0);
        assert!(a.verify().unwrap().ok);
    }

    #[test]
    fn key_is_created_once() {
        let dir = temp_dir("keyfile");
        let a = load_or_create_key(&dir.join("ledger.key")).unwrap();
        let b = load_or_create_key(&dir.join("ledger.key")).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
    }
}
