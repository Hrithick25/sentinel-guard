//! Decisions, findings and verdicts.

use serde::{Deserialize, Serialize};

/// What the proxy does with a message. Ordered: the strongest finding wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Forward unchanged.
    Allow,
    /// Forward, but record it and mark the session tainted (results) or suspicious.
    Flag,
    /// Do not forward until a human approves (`sentinel approve`).
    Hold,
    /// Never forward.
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Where in the traffic a finding was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Surface {
    ToolMetadata,
    ToolResult,
    Argument,
    Resource,
    Sampling,
    Registry,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable rule id, e.g. `OBF-TAGS`, `PIN-CHANGED`, `ARG-SSRF`.
    pub rule: String,
    pub severity: Severity,
    pub decision: Decision,
    pub surface: Surface,
    /// Human-readable reason. Never contains secret values.
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// Combined risk score of the inspected text, when the finding comes from scoring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f32>,
}

impl Finding {
    pub fn new(
        rule: &str,
        severity: Severity,
        decision: Decision,
        surface: Surface,
        message: impl Into<String>,
    ) -> Self {
        Self {
            rule: rule.to_owned(),
            severity,
            decision,
            surface,
            message: message.into(),
            tool: None,
            score: None,
        }
    }

    pub fn with_tool(mut self, tool: &str) -> Self {
        self.tool = Some(tool.to_owned());
        self
    }

    pub fn with_score(mut self, score: f32) -> Self {
        self.score = Some(score);
        self
    }
}

/// The engine's answer for one message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    pub decision: Decision,
    pub findings: Vec<Finding>,
    /// For `tools/list` results: tool names the proxy must strip before forwarding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_tools: Vec<String>,
    /// For held tool calls: the fingerprint `sentinel approve` takes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    /// In shadow mode: the decision that would have been enforced (the real one is Allow).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow_decision: Option<Decision>,
}

impl Default for Verdict {
    fn default() -> Self {
        Self::allow()
    }
}

impl Verdict {
    pub fn allow() -> Self {
        Self {
            decision: Decision::Allow,
            findings: Vec::new(),
            blocked_tools: Vec::new(),
            approval_id: None,
            shadow_decision: None,
        }
    }

    pub fn push(&mut self, finding: Finding) {
        self.decision = self.decision.max(finding.decision);
        self.findings.push(finding);
    }

    pub fn extend(&mut self, findings: impl IntoIterator<Item = Finding>) {
        for f in findings {
            self.push(f);
        }
    }

    pub fn block_tool(&mut self, name: &str) {
        if !self.blocked_tools.iter().any(|t| t == name) {
            self.blocked_tools.push(name.to_owned());
        }
    }
}
