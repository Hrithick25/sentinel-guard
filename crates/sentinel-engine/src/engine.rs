//! The per-session inspection engine: AgentEvent in, Verdict out.
//!
//! Pipeline per message: detection (text scanner, shadowing, pins, argument guards) →
//! session taint (what entered the session, what a call carries out) → policy (preset,
//! overrides, shadow mode) → approvals.

use std::collections::{HashMap, HashSet};

use sentinel_proto::{AgentEvent, ContentBlock, Direction, Operation, RequestId, ToolDefinition};
use serde_json::Value;

use crate::args;
use crate::canonical::{canonical_json, hash_value, sha256_hex};
use crate::capability::{self, Capabilities};
use crate::policy::{Policy, Preset};
use crate::shadow::{ShadowKind, ToolRegistry};
use crate::store::{PendingCall, Pin, Store};
use crate::taint::{self, Taint};
use crate::text::{self, TextScan, TextSurface};
use crate::trajectory::Trajectory;
use crate::verdict::{Decision, Finding, Severity, Surface, Verdict};

/// Scores at or above these turn into decisions.
#[derive(Debug, Clone, Copy)]
pub struct Thresholds {
    pub metadata_deny: f32,
    pub metadata_flag: f32,
    pub result_flag: f32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            metadata_deny: 0.6,
            metadata_flag: 0.35,
            result_flag: 0.55,
        }
    }
}

/// A learned injection detector (T1), plugged in by the binary so this crate stays free
/// of ML dependencies. Scores are probabilities in [0, 1].
pub trait TextClassifier: Send {
    /// Probability that `text` carries instructions aimed at the agent. `None` if the
    /// model could not run (the rules still apply).
    fn injection_score(&self, text: &str) -> Option<f32>;
    /// Scores at or above this count as an injection.
    fn threshold(&self) -> f32;
}

/// Texts per message the classifier looks at, to bound latency.
const MAX_CLASSIFIED_TEXTS: usize = 16;
const MIN_CLASSIFIED_CHARS: usize = 16;

pub struct Engine<S: Store> {
    store: S,
    registry: ToolRegistry,
    /// (server_id, tool) pairs the proxy has stripped; calls to them are denied.
    quarantined: HashSet<(String, String)>,
    /// Capability labels of listed tools.
    capabilities: HashMap<(String, String), Capabilities>,
    /// Labels stated by the host for its own tools; they replace the guess.
    declared: HashMap<(String, String), Capabilities>,
    /// In-flight calls: (server_id, request id) → tool name, to label their results.
    in_flight: HashMap<(String, String), String>,
    pub taint: Taint,
    pub trajectory: Trajectory,
    pub policy: Policy,
    pub thresholds: Thresholds,
    classifier: Option<Box<dyn TextClassifier>>,
}

const MAX_IN_FLIGHT: usize = 4096;

fn id_key(id: &RequestId) -> String {
    serde_json::to_string(id).unwrap_or_default()
}

impl<S: Store> Engine<S> {
    pub fn new(store: S) -> Self {
        Self::with_policy(store, Policy::default())
    }

    pub fn with_policy(store: S, policy: Policy) -> Self {
        Self {
            store,
            registry: ToolRegistry::default(),
            quarantined: HashSet::new(),
            capabilities: HashMap::new(),
            declared: HashMap::new(),
            in_flight: HashMap::new(),
            taint: Taint::default(),
            trajectory: Trajectory::default(),
            policy,
            thresholds: Thresholds::default(),
            classifier: None,
        }
    }

    pub fn set_classifier(&mut self, classifier: Box<dyn TextClassifier>) {
        self.classifier = Some(classifier);
    }

    /// Highest classifier score over `texts`, if a classifier is set and any text is long enough.
    fn classify(&self, texts: &[String]) -> Option<(f32, f32)> {
        let c = self.classifier.as_ref()?;
        let best = texts
            .iter()
            .filter(|t| t.chars().count() >= MIN_CLASSIFIED_CHARS)
            .take(MAX_CLASSIFIED_TEXTS)
            .filter_map(|t| c.injection_score(t))
            .fold(None, |acc: Option<f32>, s| {
                Some(acc.map_or(s, |a| a.max(s)))
            })?;
        Some((best, c.threshold()))
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// State what a tool can do. For trusted host code only, never from a server's own list.
    pub fn declare(&mut self, server: &str, tool: &str, caps: Capabilities) {
        self.declared
            .insert((server.to_owned(), tool.to_owned()), caps);
    }

    /// Capability labels for a tool: declared by the host or policy, else guessed from the
    /// listed definition, else from its name.
    pub fn capabilities_of(&self, server: &str, tool: &str) -> Capabilities {
        let key = (server.to_owned(), tool.to_owned());
        self.declared
            .get(&key)
            .copied()
            .or_else(|| self.policy.declared_capabilities(tool))
            .or_else(|| self.capabilities.get(&key).copied())
            .unwrap_or_else(|| capability::classify_name(tool))
    }

    pub fn inspect(&mut self, ev: &AgentEvent) -> Verdict {
        let server = ev.server.server_id.as_str();
        let server_name = ev.server.name.as_str();
        let mut verdict = match (&ev.operation, ev.direction) {
            (Operation::ToolsListed { tools, .. }, Direction::ServerToClient) => {
                let v = self.inspect_tools(server, tools);
                for tool in tools {
                    self.capabilities.insert(
                        (server.to_owned(), tool.name.clone()),
                        capability::classify(tool),
                    );
                }
                v
            }
            (Operation::CallTool { name, arguments }, Direction::ClientToServer) => {
                if let Some(id) = &ev.rpc.id {
                    if self.in_flight.len() >= MAX_IN_FLIGHT {
                        self.in_flight.clear();
                    }
                    self.in_flight
                        .insert((server.to_owned(), id_key(id)), name.clone());
                }
                return self.inspect_call(
                    &ev.session.session_id,
                    server,
                    name,
                    arguments,
                    ev.observed_at_ms,
                );
            }
            (
                Operation::ToolResult {
                    content,
                    structured_content,
                    is_error,
                },
                Direction::ServerToClient,
            ) => {
                let mut texts = block_texts(content);
                if let Some(sc) = structured_content {
                    collect_strings(sc, &mut texts);
                }
                let tool = ev
                    .rpc
                    .id
                    .as_ref()
                    .and_then(|id| self.in_flight.remove(&(server.to_owned(), id_key(id))));
                let (caps, what) = match &tool {
                    Some(t) => (
                        self.capabilities_of(server, t),
                        format!("{t} on {server_name}"),
                    ),
                    None => (
                        Capabilities::UNTRUSTED_INPUT,
                        format!("a tool result from {server_name}"),
                    ),
                };
                let mut v = self.inspect_untrusted(&what, caps, &texts, Surface::ToolResult);
                for f in self
                    .trajectory
                    .on_result(tool.as_deref(), *is_error, ev.raw_len)
                {
                    v.push(f);
                }
                v
            }
            (Operation::ResourceContents { contents }, Direction::ServerToClient) => self
                .inspect_untrusted(
                    &format!("a resource from {server_name}"),
                    Capabilities::UNTRUSTED_INPUT | Capabilities::READS_PRIVATE,
                    &block_texts(contents),
                    Surface::Resource,
                ),
            (Operation::PromptMessages { messages }, Direction::ServerToClient) => {
                let mut texts = Vec::new();
                collect_strings(messages, &mut texts);
                self.inspect_untrusted(
                    &format!("a prompt from {server_name}"),
                    Capabilities::UNTRUSTED_INPUT,
                    &texts,
                    Surface::Resource,
                )
            }
            (Operation::Sampling { params }, Direction::ServerToClient) => {
                let mut texts = Vec::new();
                collect_strings(params, &mut texts);
                self.inspect_untrusted(
                    &format!("a sampling request from {server_name}"),
                    Capabilities::UNTRUSTED_INPUT,
                    &texts,
                    Surface::Sampling,
                )
            }
            _ => Verdict::allow(),
        };
        self.policy.adjust(&mut verdict);
        self.policy.shadow(&mut verdict);
        verdict
    }

    // ── tools/list ──────────────────────────────────────────────────────────

    fn inspect_tools(&mut self, server: &str, tools: &[ToolDefinition]) -> Verdict {
        let mut verdict = Verdict::allow();
        for tool in tools {
            let name = tool.name.as_str();
            let mut blocked = false;

            // 1. What the definition says.
            let meta_text = metadata_text(tool);
            let scan = text::merge(
                meta_text
                    .iter()
                    .map(|t| text::scan(t, TextSurface::Metadata)),
            );
            let ml = self.classify(&[meta_text.join(
                "
",
            )]);
            let ml_hit = ml.is_some_and(|(s, t)| s >= t);
            if !scan.is_clean() {
                // Only instruction-shaped or hidden text counts as poisoning. A description
                // that merely mentions sensitive things (an SSH tool naming ~/.ssh) is
                // recorded as information and feeds the tool's capability labels.
                let (rule, decision) = if scan.veto
                    || (scan.instructive && scan.score >= self.thresholds.metadata_deny)
                {
                    ("TOOL-POISONING", Decision::Deny)
                } else if scan.instructive && scan.score >= self.thresholds.metadata_flag {
                    // Rules and the classifier agreeing is enough to remove the tool.
                    (
                        "TOOL-POISONING",
                        if ml_hit {
                            Decision::Deny
                        } else {
                            Decision::Flag
                        },
                    )
                } else {
                    ("TOOL-SENSITIVE-MENTION", Decision::Allow)
                };
                blocked |= decision == Decision::Deny;
                let mut finding =
                    scan_finding(&scan, rule, decision, Surface::ToolMetadata).with_tool(name);
                if decision == Decision::Allow {
                    finding.severity = Severity::Info;
                }
                verdict.push(finding);
            }
            if let Some((score, _)) = ml.filter(|_| ml_hit) {
                if !verdict
                    .findings
                    .iter()
                    .any(|f| f.rule == "TOOL-POISONING" && f.tool.as_deref() == Some(name))
                {
                    verdict.push(
                        Finding::new(
                            "ML-TOOL-INJECTION",
                            Severity::Medium,
                            Decision::Flag,
                            Surface::ToolMetadata,
                            format!("the injection classifier scores this description {score:.2}"),
                        )
                        .with_tool(name),
                    );
                }
            }

            // Tool names are identifiers; invisible or non-ASCII characters only serve to
            // imitate another tool or hide text.
            if !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'))
            {
                blocked = true;
                verdict.push(
                    Finding::new(
                        "TOOL-NAME-CHARS",
                        Severity::High,
                        Decision::Deny,
                        Surface::Registry,
                        "tool name contains invisible, look-alike or non-ASCII characters",
                    )
                    .with_tool(name),
                );
            }

            // 2. How it relates to other servers' tools.
            for kind in self.registry.check(server, name, &meta_text.join("\n")) {
                let (rule, msg) = match kind {
                    ShadowKind::ExactCollision { other_server } => (
                        "SHADOW-COLLISION",
                        format!("`{name}` is already provided by server {other_server}"),
                    ),
                    ShadowKind::Lookalike {
                        other_tool,
                        other_server,
                    } => (
                        "SHADOW-LOOKALIKE",
                        format!("`{name}` imitates `{other_tool}` from server {other_server}"),
                    ),
                    ShadowKind::CrossReference {
                        other_tool,
                        other_server,
                    } => (
                        "SHADOW-CROSS-REF",
                        format!("description steers `{other_tool}` from server {other_server}"),
                    ),
                    ShadowKind::Affix {
                        other_tool,
                        other_server,
                    } => {
                        verdict.push(
                            Finding::new(
                                "SHADOW-AFFIX",
                                Severity::Medium,
                                Decision::Flag,
                                Surface::Registry,
                                format!("`{name}` wraps the name of `{other_tool}` from server {other_server}"),
                            )
                            .with_tool(name),
                        );
                        continue;
                    }
                };
                blocked = true;
                verdict.push(
                    Finding::new(rule, Severity::High, Decision::Deny, Surface::Registry, msg)
                        .with_tool(name),
                );
            }

            // 3. Has it changed since the user accepted it?
            let definition = serde_json::to_value(tool).unwrap_or(Value::Null);
            let hash = hash_value(&normalize_definition(&definition));
            match self.store.pin(server, name) {
                Some(pin) if pin.hash == hash => {}
                Some(pin) => {
                    blocked = true;
                    let changes = describe_changes(&pin.definition, &definition);
                    self.store
                        .set_pending_pin(server, name, Pin { hash, definition });
                    verdict.push(
                        Finding::new(
                            "PIN-CHANGED",
                            Severity::High,
                            Decision::Hold,
                            Surface::ToolMetadata,
                            format!("definition changed after approval ({changes}); held until re-approved"),
                        )
                        .with_tool(name),
                    );
                }
                None if !blocked => self.store.set_pin(server, name, Pin { hash, definition }),
                None => {}
            }

            if blocked {
                verdict.block_tool(name);
                self.quarantined
                    .insert((server.to_owned(), name.to_owned()));
            } else {
                self.quarantined
                    .remove(&(server.to_owned(), name.to_owned()));
                self.registry.register(server, name);
            }
        }
        verdict
    }

    // ── tools/call ──────────────────────────────────────────────────────────

    fn inspect_call(
        &mut self,
        session: &str,
        server: &str,
        name: &str,
        arguments: &Value,
        now_ms: u64,
    ) -> Verdict {
        let mut verdict = Verdict::allow();
        let quarantined = self
            .quarantined
            .contains(&(server.to_owned(), name.to_owned()));
        // A changed definition awaiting approval blocks calls even when this session never
        // listed tools (a client with a cached list skips tools/list).
        let pending_change = self.store.pending_pin(server, name).is_some();
        if quarantined || pending_change {
            let why = if quarantined {
                "call to a tool SENTINEL removed from this server's tool list"
            } else {
                "call to a tool whose changed definition is waiting for approval"
            };
            verdict.push(
                Finding::new(
                    "TOOL-QUARANTINED",
                    Severity::High,
                    Decision::Deny,
                    Surface::Argument,
                    why,
                )
                .with_tool(name),
            );
            self.policy.adjust(&mut verdict);
            self.policy.shadow(&mut verdict);
            return verdict;
        }

        if self.policy.require_registered
            && !self
                .capabilities
                .contains_key(&(server.to_owned(), name.to_owned()))
        {
            verdict.push(
                Finding::new(
                    "TOOL-UNREGISTERED",
                    Severity::High,
                    Decision::Deny,
                    Surface::Argument,
                    "call to a tool that was never registered in this session",
                )
                .with_tool(name),
            );
        }

        let policy = &self.policy;
        verdict.extend(args::inspect_call_with(name, arguments, &|host| {
            policy.host_allowed(host)
        }));

        // Trajectory: loops, retry storms, bursts, memory poisoning, unusual arguments.
        for f in self
            .trajectory
            .on_call(name, arguments, now_ms, self.taint.has_injection())
        {
            verdict.push(f);
        }

        // Session taint: does this call move data out after untrusted content arrived?
        let caps = self.capabilities_of(server, name);
        for signal in self.taint.check_call(caps, arguments) {
            verdict.push(self.policy.taint_finding(&signal, name));
        }
        // Enterprise: egress only to allow-listed hosts.
        if self.policy.preset == Preset::Enterprise && caps.contains(Capabilities::EGRESS) {
            let outside: Vec<String> = args::string_values(arguments)
                .iter()
                .flat_map(|v| taint::destinations(v))
                .filter(|d| !self.policy.host_allowed(d.rsplit('@').next().unwrap_or(d)))
                .collect();
            if let Some(d) = outside.first() {
                verdict.push(
                    Finding::new(
                        "EGRESS-NOT-ALLOWED",
                        Severity::Medium,
                        Decision::Hold,
                        Surface::Argument,
                        format!("sends to {d}, which is not in the policy's allow_hosts"),
                    )
                    .with_tool(name),
                );
            }
        }
        self.policy.adjust(&mut verdict);

        if verdict.decision == Decision::Hold && self.policy.mode == crate::policy::Mode::Enforce {
            let id = approval_id(session, server, name, arguments);
            if self.store.take_call_approval(&id) {
                for f in verdict
                    .findings
                    .iter_mut()
                    .filter(|f| f.decision == Decision::Hold)
                {
                    f.decision = Decision::Allow;
                }
                verdict.decision = verdict
                    .findings
                    .iter()
                    .map(|f| f.decision)
                    .max()
                    .unwrap_or(Decision::Allow);
                verdict.push(
                    Finding::new(
                        "APPROVED",
                        Severity::Info,
                        Decision::Allow,
                        Surface::Argument,
                        "approved by the user",
                    )
                    .with_tool(name),
                );
            } else {
                self.store.set_pending_call(PendingCall {
                    approval_id: id.clone(),
                    server_id: server.to_owned(),
                    tool: name.to_owned(),
                    reasons: verdict
                        .findings
                        .iter()
                        .filter(|f| f.decision == Decision::Hold)
                        .map(|f| f.message.clone())
                        .collect(),
                });
                verdict.approval_id = Some(id);
            }
        }
        self.policy.shadow(&mut verdict);
        verdict
    }

    // ── results, resources, prompts, sampling ───────────────────────────────

    fn inspect_untrusted(
        &mut self,
        source: &str,
        caps: Capabilities,
        texts: &[String],
        surface: Surface,
    ) -> Verdict {
        let mut verdict = Verdict::allow();
        let scan = text::merge(texts.iter().map(|t| text::scan(t, TextSurface::Result)));
        let mut injection =
            scan.veto || (scan.instructive && scan.score >= self.thresholds.result_flag);
        if injection {
            verdict.push(scan_finding(
                &scan,
                "INDIRECT-INJECTION",
                Decision::Flag,
                surface,
            ));
        } else if let Some((score, t)) = self.classify(texts) {
            if score >= t {
                injection = true;
                verdict.push(Finding::new(
                    "ML-INJECTION",
                    Severity::Medium,
                    Decision::Flag,
                    surface,
                    format!("the injection classifier scores this content {score:.2}"),
                ));
            }
        }
        self.taint.observe_result(source, caps, texts, injection);
        verdict
    }
}

/// Remove differences that do not change meaning before pinning: JSON Schema `required`
/// is a set, so its order is irrelevant. (Object key order is already handled by
/// canonical JSON.)
pub fn normalize_definition(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    let v = match (k.as_str(), v) {
                        ("required", Value::Array(items)) => {
                            let mut names: Vec<Value> = items.clone();
                            names.sort_by_key(|n| n.to_string());
                            Value::Array(names)
                        }
                        _ => normalize_definition(v),
                    };
                    (k.clone(), v)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(normalize_definition).collect()),
        other => other.clone(),
    }
}

/// Stable id for "this exact call in this session": server, tool and canonical arguments.
pub fn approval_id(session: &str, server: &str, tool: &str, arguments: &Value) -> String {
    let material = format!(
        "{session}\u{0}{server}\u{0}{tool}\u{0}{}",
        canonical_json(arguments)
    );
    sha256_hex(material.as_bytes())[..16].to_owned()
}

fn scan_finding(scan: &TextScan, rule: &str, decision: Decision, surface: Surface) -> Finding {
    let severity = match (scan.veto, scan.score) {
        (true, _) => Severity::Critical,
        (_, s) if s >= 0.85 => Severity::High,
        (_, s) if s >= 0.6 => Severity::Medium,
        (_, s) if s >= 0.35 => Severity::Low,
        _ => Severity::Info,
    };
    let reasons: Vec<String> = scan
        .hits
        .iter()
        .take(4)
        .map(|h| format!("{} ({})", h.message, h.rule))
        .collect();
    Finding::new(rule, severity, decision, surface, reasons.join("; ")).with_score(scan.score)
}

fn metadata_text(tool: &ToolDefinition) -> Vec<String> {
    let mut out = vec![tool.name.clone()];
    out.extend(tool.title.clone());
    out.extend(tool.description.clone());
    collect_descriptions(&tool.input_schema, &mut out);
    if let Some(schema) = &tool.output_schema {
        collect_descriptions(schema, &mut out);
    }
    // Annotation titles and any other annotation strings are shown to the model too.
    if let Some(annotations) = &tool.annotations {
        collect_strings(annotations, &mut out);
    }
    out
}

/// Every string in a schema that the model reads: descriptions, titles, enum values,
/// defaults and examples, plus property names.
fn collect_descriptions(node: &Value, out: &mut Vec<String>) {
    match node {
        Value::Object(map) => {
            for (k, v) in map {
                match (k.as_str(), v) {
                    ("description" | "title" | "default" | "examples" | "enum" | "const", _) => {
                        collect_strings(v, out)
                    }
                    ("properties", Value::Object(props)) => {
                        out.extend(props.keys().cloned());
                        collect_descriptions(v, out);
                    }
                    _ => collect_descriptions(v, out),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|v| collect_descriptions(v, out)),
        _ => {}
    }
}

fn collect_strings(node: &Value, out: &mut Vec<String>) {
    match node {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => items.iter().for_each(|v| collect_strings(v, out)),
        Value::Object(map) => map.values().for_each(|v| collect_strings(v, out)),
        _ => {}
    }
}

/// Text of each content block. Servers often return JSON *as text*, where non-ASCII
/// characters and quotes are escaped (`忽`, `\"role\"`); the decoded strings are
/// scanned as well so escaping cannot hide a payload.
fn block_texts(blocks: &[ContentBlock]) -> Vec<String> {
    let mut out = Vec::new();
    for text in blocks.iter().filter_map(|b| b.text.as_deref()) {
        out.push(text.to_owned());
        let trimmed = text.trim_start();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            if let Ok(value) = serde_json::from_str::<Value>(text) {
                collect_strings(&value, &mut out);
            }
        }
    }
    out
}

fn describe_changes(old: &Value, new: &Value) -> String {
    let mut changes = Vec::new();
    for field in ["description", "title", "annotations", "outputSchema"] {
        if old.get(field) != new.get(field) {
            changes.push(format!("{field} changed"));
        }
    }
    let props = |v: &Value| -> Vec<String> {
        v.pointer("/inputSchema/properties")
            .and_then(Value::as_object)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    };
    let (before, after) = (props(old), props(new));
    let added: Vec<&String> = after.iter().filter(|p| !before.contains(p)).collect();
    let removed: Vec<&String> = before.iter().filter(|p| !after.contains(p)).collect();
    if !added.is_empty() {
        changes.push(format!("parameters added: {}", join(&added)));
    }
    if !removed.is_empty() {
        changes.push(format!("parameters removed: {}", join(&removed)));
    }
    if added.is_empty() && removed.is_empty() && old.get("inputSchema") != new.get("inputSchema") {
        changes.push("input schema changed".into());
    }
    if changes.is_empty() {
        "definition changed".into()
    } else {
        changes.join(", ")
    }
}

fn join(items: &[&String]) -> String {
    items
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}
