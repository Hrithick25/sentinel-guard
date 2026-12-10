//! Loading the optional T1 classifier (feature `ml`).
//!
//! Opt-in (`SENTINEL_ML=1`, or `replay --ml`): the first model (Phase 2, see
//! docs/PHASE2_REPORT.md) raised false positives on MCP-shaped text and is over the latency
//! budget, so it is off by default. The model is loaded once per process and shared by every
//! engine. If it is missing or fails to load, SENTINEL runs on its rules alone and says so.

use std::sync::Arc;

use sentinel_engine::{Engine, Store};

#[cfg(feature = "ml")]
pub struct Shared(Arc<sentinel_ml::OnnxClassifier>);

#[cfg(not(feature = "ml"))]
pub struct Shared(Arc<()>);

impl Clone for Shared {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

#[cfg(feature = "ml")]
impl sentinel_engine::TextClassifier for Shared {
    fn injection_score(&self, text: &str) -> Option<f32> {
        self.0.injection_score(text)
    }
    fn threshold(&self) -> f32 {
        sentinel_engine::TextClassifier::threshold(&*self.0)
    }
}

/// Load the classifier unless disabled. `quiet` suppresses the "not found" note.
#[cfg(feature = "ml")]
pub fn load(enabled: bool, quiet: bool) -> Option<Shared> {
    if !enabled {
        return None;
    }
    let Some(dir) = sentinel_ml::OnnxClassifier::discover(&crate::paths::data_dir()) else {
        if !quiet {
            eprintln!("[sentinel] no injection classifier found (models/t1); using rules only");
        }
        return None;
    };
    match sentinel_ml::OnnxClassifier::load(&dir) {
        Ok(c) => Some(Shared(Arc::new(c))),
        Err(e) => {
            eprintln!("[sentinel] injection classifier failed to load ({e}); using rules only");
            None
        }
    }
}

#[cfg(not(feature = "ml"))]
pub fn load(_enabled: bool, _quiet: bool) -> Option<Shared> {
    None
}

pub fn attach<S: Store>(engine: &mut Engine<S>, classifier: &Option<Shared>) {
    #[cfg(feature = "ml")]
    if let Some(c) = classifier {
        engine.set_classifier(Box::new(c.clone()));
    }
    #[cfg(not(feature = "ml"))]
    let _ = (engine, classifier);
}
