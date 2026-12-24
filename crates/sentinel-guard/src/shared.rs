//! Session history shared by every `sentinel run` wrapper of one MCP client.
//!
//! A client starts one wrapper per MCP server, but the agent behind them is one: a page
//! read through one server can steer a send through another. Each wrapper appends what
//! its server's results brought in to `$SENTINEL_HOME/shared/<client>.jsonl` *before* the
//! client sees the result, and reads the file before it judges a call.
//!
//! A session lasts while any wrapper of the client is alive. Each holds a shared OS lock
//! on `<client>.live`; the OS drops it even after a crash. A wrapper that can take that
//! lock exclusively is the first one, and starts an empty history. Windows of one client
//! share a history unless `SENTINEL_SESSION` gives them different names.
//!
//! The file holds fingerprints of private text, not the text, but does name addresses
//! and tools.

use std::fs::{File, OpenOptions};
use std::io::{Error, Read, Result, Seek, SeekFrom, Write};
use std::path::PathBuf;

use sentinel_engine::TaintDelta;

use crate::paths;

pub struct SharedHistory {
    log: PathBuf,
    writers: File,
    offset: u64,
    /// Held for as long as this wrapper runs.
    _live: File,
}

fn lock_file(path: PathBuf) -> Result<File> {
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)?;
    paths::restrict(&path);
    Ok(f)
}

impl SharedHistory {
    pub fn join(client: Option<&str>) -> Result<Self> {
        let name = std::env::var("SENTINEL_SESSION")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| client.map(str::to_owned))
            .unwrap_or_else(|| "default".into());
        // Hashed: the name comes from a config file and must not choose the path.
        let stem = &sentinel_engine::canonical::sha256_hex(name.as_bytes())[..16];
        let dir = paths::data_dir().join("shared");
        paths::create_private_dir(&dir)?;
        let log = dir.join(format!("{stem}.jsonl"));
        let live = lock_file(dir.join(format!("{stem}.live")))?;
        if live.try_lock().is_ok() {
            paths::write_private(&log, b"")?;
            live.unlock()?;
        }
        live.lock_shared()?;
        Ok(Self {
            log,
            writers: lock_file(dir.join(format!("{stem}.lock")))?,
            offset: 0,
            _live: live,
        })
    }

    /// What was added since the last call, by any wrapper.
    pub fn pull(&mut self) -> Result<Vec<TaintDelta>> {
        let mut f = File::open(&self.log)?;
        if f.metadata()?.len() < self.offset {
            return Err(Error::other("the shared history was cut short"));
        }
        f.seek(SeekFrom::Start(self.offset))?;
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes)?;
        // A line still being written is read next time: its result is not delivered yet.
        let end = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        let deltas = bytes[..end]
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_slice(l).map_err(Error::other))
            .collect::<Result<Vec<_>>>()?;
        self.offset += end as u64;
        Ok(deltas)
    }

    pub fn push(&self, deltas: &[TaintDelta]) -> Result<()> {
        let mut text = String::new();
        for d in deltas {
            text.push_str(&serde_json::to_string(d).map_err(Error::other)?);
            text.push('\n');
        }
        self.writers.lock()?;
        let result = OpenOptions::new()
            .append(true)
            .open(&self.log)
            .and_then(|mut f| f.write_all(text.as_bytes()));
        self.writers.unlock()?;
        result
    }
}
