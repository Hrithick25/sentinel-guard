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
//! Limitation, as in the Python store: removing records from the *end* is only detectable
//! by comparing with a previously exported head (`Ledger::head`).

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Bodies larger than this are rejected so the tail read always finds a whole record.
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

pub struct Ledger {
    path: PathBuf,
    key: Vec<u8>,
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
        Ok(Self { path, key })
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
    pub fn append(&self, body: Value) -> Result<Record> {
        let size = body.to_string().len();
        if size > MAX_RECORD_BYTES {
            return Err(LedgerError::TooLarge(size));
        }
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&self.path)?;
        file.lock()?;
        let result = (|| {
            let (prev, seq) = match last_record(&mut file)? {
                Some(r) => (r.hash, r.seq + 1),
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
            Ok(record)
        })();
        let _ = file.unlock();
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
        Ok(VerifyReport {
            ok: true,
            records: records.len() as u64,
            head: records.last().map(|r| r.hash.clone()),
            error: None,
        })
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
    fn key_is_created_once() {
        let dir = temp_dir("keyfile");
        let a = load_or_create_key(&dir.join("ledger.key")).unwrap();
        let b = load_or_create_key(&dir.join("ledger.key")).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
    }
}
