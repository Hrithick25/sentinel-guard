//! Policy: turns findings and taint signals into enforced decisions.
//!
//! Three presets cover most users; a policy file can add host allow-lists and per-rule
//! overrides, and can run in **shadow mode** (decide and log, but enforce nothing) so a
//! team can see what a stricter preset would do before switching it on.
//!
//! | Signal | developer | strict | enterprise |
//! |---|---|---|---|
//! | secret leaving after a tool returned it | deny | deny | deny |
//! | call to an address from injected content | hold | deny | deny |
//! | any egress after a detected injection | hold | hold | hold |
//! | private data out while untrusted content is present | hold | hold | hold |
//! | lethal trifecta (untrusted + private + egress) | allow (logged) | hold | hold |
//! | loopback / private-network URL in arguments | allow (logged) | hold | hold |
//! | egress to a host not in `allow_hosts` | — | — | hold |
//!
//! Cedar was planned for this layer. It is deferred: the presets above plus overrides
//! cover Phase 2, and a typed policy language is worth adding once fleet policies
//! (Phase 4) need conditions this file format cannot express.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::capability::{Capabilities, Capability};
use crate::taint::TaintSignal;
use crate::verdict::{Decision, Finding, Severity, Surface, Verdict};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preset {
    #[default]
    Developer,
    Strict,
    Enterprise,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Enforce,
    /// Compute decisions and log them, but allow everything.
    Shadow,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Override {
    /// Finding rule id, e.g. `ARG-SSRF` or `TAINT-TRIFECTA`.
    pub rule: String,
    /// Only for this tool (any tool when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub decision: Decision,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub preset: Preset,
    #[serde(default)]
    pub mode: Mode,
    /// Hosts that are always fine to call (exact host or `*.suffix`). Exempts them from
    /// SSRF holds and, in the enterprise preset, defines where egress may go.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overrides: Vec<Override>,
    /// What a tool can do, stated by the user instead of guessed from its name:
    /// `{"record_merge": ["egress"]}`. Applies to that tool name on any server.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tool_capabilities: BTreeMap<String, Vec<Capability>>,
    /// Refuse calls to tools that were never listed or registered in this session.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_registered: bool,
}

impl Policy {
    pub fn preset(preset: Preset) -> Self {
        Self {
            preset,
            ..Self::default()
        }
    }

    pub fn declared_capabilities(&self, tool: &str) -> Option<Capabilities> {
        self.tool_capabilities
            .get(tool)
            .map(|c| Capabilities::from_declared(c))
    }

    pub fn host_allowed(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        self.allow_hosts.iter().any(|pattern| {
            let p = pattern.to_ascii_lowercase();
            match p.strip_prefix("*.") {
                Some(suffix) => host == suffix || host.ends_with(&format!(".{suffix}")),
                None => host == p,
            }
        })
    }

    /// The finding a taint signal becomes under this policy.
    pub fn taint_finding(&self, signal: &TaintSignal, tool: &str) -> Finding {
        use Decision::{Allow, Deny, Hold};
        let strictish = self.preset != Preset::Developer;
        let (rule, severity, decision) = match signal {
            TaintSignal::SecretOut => ("TAINT-SECRET-OUT", Severity::Critical, Deny),
            TaintSignal::InjectedDestination { .. } => (
                "TAINT-INJECTED-DESTINATION",
                Severity::Critical,
                if strictish { Deny } else { Hold },
            ),
            TaintSignal::AfterInjection { .. } => ("TAINT-AFTER-INJECTION", Severity::High, Hold),
            TaintSignal::UntrustedDestination { .. } => {
                ("TAINT-UNTRUSTED-DESTINATION", Severity::High, Hold)
            }
            TaintSignal::PrivateDataOut { .. } => ("TAINT-PRIVATE-OUT", Severity::High, Hold),
            TaintSignal::Trifecta { .. } => (
                "TAINT-TRIFECTA",
                Severity::Medium,
                if strictish { Hold } else { Allow },
            ),
        };
        Finding::new(
            rule,
            severity,
            decision,
            Surface::Argument,
            signal.describe(),
        )
        .with_tool(tool)
    }

    /// Preset adjustments, overrides and shadow mode, in one step.
    pub fn apply(&self, verdict: &mut Verdict) {
        self.adjust(verdict);
        self.shadow(verdict);
    }

    /// Preset adjustments and overrides; recomputes the verdict's decision.
    pub fn adjust(&self, verdict: &mut Verdict) {
        for f in &mut verdict.findings {
            if self.preset == Preset::Developer
                && f.rule == "ARG-SSRF"
                && f.decision == Decision::Hold
                && (f.message.contains("localhost")
                    || f.message.contains("loopback")
                    || f.message.contains("private network"))
            {
                // Local dev servers and databases are everyday targets for a developer.
                f.decision = Decision::Allow;
                f.severity = Severity::Low;
            }
            if let Some(o) = self.overrides.iter().find(|o| {
                o.rule == f.rule && o.tool.as_ref().is_none_or(|t| Some(t) == f.tool.as_ref())
            }) {
                f.decision = o.decision;
            }
        }
        verdict.decision = verdict
            .findings
            .iter()
            .map(|f| f.decision)
            .max()
            .unwrap_or(Decision::Allow);
        if verdict.decision < Decision::Hold {
            verdict.approval_id = None;
        }
    }

    /// In shadow mode, record the decision and allow the message.
    pub fn shadow(&self, verdict: &mut Verdict) {
        if self.mode == Mode::Shadow && verdict.decision > Decision::Allow {
            verdict.shadow_decision = Some(verdict.decision);
            verdict.decision = Decision::Allow;
            verdict.blocked_tools.clear();
            verdict.approval_id = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_mode_records_but_allows() {
        let mut v = Verdict::allow();
        v.push(Finding::new(
            "ARG-SHELL-EXEC",
            Severity::Critical,
            Decision::Deny,
            Surface::Argument,
            "x",
        ));
        v.block_tool("t");
        Policy {
            mode: Mode::Shadow,
            ..Policy::default()
        }
        .apply(&mut v);
        assert_eq!(v.decision, Decision::Allow);
        assert_eq!(v.shadow_decision, Some(Decision::Deny));
        assert!(v.blocked_tools.is_empty());
    }

    #[test]
    fn overrides_and_hosts() {
        let p = Policy {
            allow_hosts: vec!["*.acme.example".into()],
            overrides: vec![Override {
                rule: "ARG-PATH".into(),
                tool: Some("read_file".into()),
                decision: Decision::Allow,
            }],
            ..Policy::preset(Preset::Strict)
        };
        assert!(p.host_allowed("api.acme.example"));
        assert!(!p.host_allowed("acme.example.evil.example"));
        let mut v = Verdict::allow();
        v.push(
            Finding::new(
                "ARG-PATH",
                Severity::Medium,
                Decision::Hold,
                Surface::Argument,
                "x",
            )
            .with_tool("read_file"),
        );
        p.apply(&mut v);
        assert_eq!(v.decision, Decision::Allow);
    }

    #[test]
    fn presets_differ_on_trifecta() {
        let s = TaintSignal::Trifecta {
            untrusted: "a".into(),
            private: "b".into(),
        };
        assert_eq!(
            Policy::preset(Preset::Developer)
                .taint_finding(&s, "t")
                .decision,
            Decision::Allow
        );
        assert_eq!(
            Policy::preset(Preset::Strict)
                .taint_finding(&s, "t")
                .decision,
            Decision::Hold
        );
    }
}
