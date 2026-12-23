//! Minimal Python boundary. The native session owns all rule and taint state.
use std::sync::Mutex;

use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use sentinel_sdk::{MemoryStore, Preset, Session};

#[pyclass(module = "sentinel_sdk._native", frozen)]
struct Inspector(Mutex<Session<MemoryStore>>);

#[pymethods]
impl Inspector {
    #[new]
    #[pyo3(signature = (preset, require_registered = false, allow_hosts = Vec::new()))]
    fn new(preset: &str, require_registered: bool, allow_hosts: Vec<String>) -> PyResult<Self> {
        let preset = match preset {
            "developer" => Preset::Developer,
            "strict" => Preset::Strict,
            "enterprise" => Preset::Enterprise,
            _ => return Err(PyValueError::new_err("unknown SENTINEL preset")),
        };
        let mut session = Session::local("local", preset);
        session.engine.policy.require_registered = require_registered;
        session.engine.policy.allow_hosts = allow_hosts;
        Ok(Self(Mutex::new(session)))
    }

    fn inspect(&self, server: &str, event: &str) -> PyResult<String> {
        if event.len() > 4 * 1024 * 1024 {
            return Err(PyValueError::new_err("event exceeds 4 MiB"));
        }
        let value =
            serde_json::from_str(event).map_err(|_| PyValueError::new_err("invalid event JSON"))?;
        let inspection = self
            .0
            .lock()
            .map_err(|_| PyRuntimeError::new_err("session unavailable"))?
            .inspect(server, &value)
            .map_err(PyValueError::new_err)?;
        serde_json::to_string(&inspection)
            .map_err(|_| PyRuntimeError::new_err("cannot encode inspection"))
    }
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Inspector>()
}
