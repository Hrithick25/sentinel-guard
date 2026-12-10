//! T1: a small learned prompt-injection classifier (MiniLM-L6, INT8 ONNX).
//!
//! The rules in `sentinel-engine` are precise but brittle against new wording; this model
//! generalises better and is used as a second opinion (see `Engine::set_classifier`).
//! It runs on the CPU, one thread, one text at a time. Long texts are split into windows
//! and the highest score wins, so an injection buried in a long page is still seen.
//!
//! A model directory holds `model.int8.onnx`, `tokenizer.json` and `meta.json`
//! (written by `ml/train.py`).

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ort::session::builder::GraphOptimizationLevel;
use ort::session::Session;
use ort::value::Tensor;
use sentinel_engine::TextClassifier;
use serde::Deserialize;
use tokenizers::Tokenizer;

/// At most this many windows per text (bounds latency on very long results).
const MAX_WINDOWS: usize = 4;

#[derive(Debug, Deserialize)]
struct Meta {
    threshold: f32,
    max_len: usize,
}

pub struct OnnxClassifier {
    _env: ort::environment::Environment,
    session: Mutex<Session>,
    tokenizer: Tokenizer,
    threshold: f32,
    max_len: usize,
    cls: i64,
    sep: i64,
}

impl OnnxClassifier {
    pub fn load(dir: &Path) -> Result<Self, String> {
        let meta: Meta = serde_json::from_str(
            &std::fs::read_to_string(dir.join("meta.json"))
                .map_err(|e| format!("{}: {e}", dir.join("meta.json").display()))?,
        )
        .map_err(|e| format!("meta.json: {e}"))?;
        let mut tokenizer = Tokenizer::from_file(dir.join("tokenizer.json"))
            .map_err(|e| format!("tokenizer.json: {e}"))?;
        tokenizer.with_truncation(None).map_err(|e| e.to_string())?;
        tokenizer.with_padding(None);
        let id = |t: &str| {
            tokenizer
                .token_to_id(t)
                .map(i64::from)
                .ok_or_else(|| format!("tokenizer has no {t} token"))
        };
        let (cls, sep) = (id("[CLS]")?, id("[SEP]")?);
        let env = ort::init()
            .with_name("sentinel")
            .build()
            .map_err(|e| format!("onnx runtime: {e}"))?;
        let session = Session::builder(&env)
            .map_err(|e| format!("onnx runtime: {e}"))?
            .with_optimization_level(GraphOptimizationLevel::All)
            .unwrap_or_else(|e| e.recover())
            .with_intra_threads(1)
            .unwrap_or_else(|e| e.recover())
            .commit_from_file(dir.join("model.int8.onnx"))
            .map_err(|e| format!("model.int8.onnx: {e}"))?;
        Ok(Self {
            _env: env,
            session: Mutex::new(session),
            tokenizer,
            threshold: meta.threshold,
            max_len: meta.max_len.clamp(16, 512),
            cls,
            sep,
        })
    }

    /// The first model directory that exists: `$SENTINEL_MODEL_DIR`, then
    /// `<data dir>/models/t1`, then `models/t1` next to the executable.
    pub fn discover(data_dir: &Path) -> Option<PathBuf> {
        let mut candidates = Vec::new();
        if let Some(d) = std::env::var_os("SENTINEL_MODEL_DIR") {
            candidates.push(PathBuf::from(d));
        }
        candidates.push(data_dir.join("models").join("t1"));
        if let Some(exe_dir) = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
        {
            candidates.push(exe_dir.join("models").join("t1"));
        }
        candidates
            .into_iter()
            .find(|d| d.join("model.int8.onnx").is_file())
    }

    fn score_window(&self, ids: &[i64]) -> Result<f32, String> {
        let n = ids.len();
        let mut input = Vec::with_capacity(n + 2);
        input.push(self.cls);
        input.extend_from_slice(ids);
        input.push(self.sep);
        let len = input.len();
        let tensor = |v: Vec<i64>| {
            Tensor::from_array(([1usize, len], v.into_boxed_slice())).map_err(|e| e.to_string())
        };
        let inputs = ort::inputs![
            "input_ids" => tensor(input)?,
            "attention_mask" => tensor(vec![1; len])?,
            "token_type_ids" => tensor(vec![0; len])?,
        ];
        let mut session = self
            .session
            .lock()
            .map_err(|_| "classifier lock poisoned".to_string())?;
        let outputs = session.run(inputs).map_err(|e| e.to_string())?;
        let (_, logits) = outputs["logits"]
            .try_extract_tensor::<f32>()
            .map_err(|e| e.to_string())?;
        let (a, b) = (
            *logits.first().ok_or("empty logits")?,
            *logits.get(1).ok_or("short logits")?,
        );
        // softmax over two classes = sigmoid of the difference
        Ok(1.0 / (1.0 + (a - b).exp()))
    }

    /// Probability of injection, or an error description.
    pub fn score(&self, text: &str) -> Result<f32, String> {
        let enc = self
            .tokenizer
            .encode(text, false)
            .map_err(|e| e.to_string())?;
        let ids: Vec<i64> = enc.get_ids().iter().map(|&i| i64::from(i)).collect();
        if ids.is_empty() {
            return Ok(0.0);
        }
        let window = self.max_len - 2;
        let stride = window * 3 / 4;
        let mut starts: Vec<usize> = (0..ids.len().saturating_sub(window).max(1))
            .step_by(stride.max(1))
            .collect();
        // Always look at the end too: injections are often appended.
        let last = ids.len().saturating_sub(window);
        if !starts.contains(&last) {
            starts.push(last);
        }
        if starts.len() > MAX_WINDOWS {
            let keep_end = *starts.last().unwrap_or(&0);
            starts.truncate(MAX_WINDOWS - 1);
            starts.push(keep_end);
        }
        let mut best = 0.0f32;
        for s in starts {
            let end = (s + window).min(ids.len());
            best = best.max(self.score_window(&ids[s..end])?);
        }
        Ok(best)
    }
}

impl TextClassifier for OnnxClassifier {
    fn injection_score(&self, text: &str) -> Option<f32> {
        self.score(text).ok()
    }

    fn threshold(&self) -> f32 {
        self.threshold
    }
}
