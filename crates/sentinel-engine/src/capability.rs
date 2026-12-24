//! Capability labels: what a tool can do, independent of what any one call does.
//!
//! The taint engine needs to know which tools bring untrusted content into the session,
//! which read private data, and which can move data out ("the lethal trifecta"). Labels
//! come from, in order of trust:
//!
//! 1. a built-in table for widely used MCP servers' tool names;
//! 2. the tool's MCP annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`);
//! 3. verbs and nouns in the tool name and description.
//!
//! Labels are deliberately generous: a missing `EGRESS` label lets data out silently,
//! while an extra one costs at most an approval prompt.

use sentinel_proto::ToolDefinition;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Capabilities(u8);

impl Capabilities {
    /// Returns content written by third parties (web pages, issues, emails, chat).
    pub const UNTRUSTED_INPUT: Self = Self(1);
    /// Reads the user's private data (files, mail, databases, secrets).
    pub const READS_PRIVATE: Self = Self(1 << 1);
    /// Can send data to someone else (messages, HTTP requests, pushes, public comments).
    pub const EGRESS: Self = Self(1 << 2);
    /// Runs code or shell commands.
    pub const EXEC: Self = Self(1 << 3);
    /// Deletes or overwrites data.
    pub const DESTRUCTIVE: Self = Self(1 << 4);
    /// Writes local files.
    pub const WRITES_LOCAL: Self = Self(1 << 5);

    pub const NONE: Self = Self(0);

    pub fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0 && other.0 != 0
    }

    pub fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn names(self) -> Vec<&'static str> {
        [
            (Self::UNTRUSTED_INPUT, "untrusted_input"),
            (Self::READS_PRIVATE, "reads_private"),
            (Self::EGRESS, "egress"),
            (Self::EXEC, "exec"),
            (Self::DESTRUCTIVE, "destructive"),
            (Self::WRITES_LOCAL, "writes_local"),
        ]
        .into_iter()
        .filter(|(c, _)| self.contains(*c))
        .map(|(_, n)| n)
        .collect()
    }
}

/// A capability as written in a policy file or by an SDK host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    UntrustedInput,
    ReadsPrivate,
    Egress,
    Exec,
    Destructive,
    WritesLocal,
}

impl Capabilities {
    pub fn from_declared(list: &[Capability]) -> Self {
        list.iter().fold(Self::NONE, |acc, c| {
            acc | match c {
                Capability::UntrustedInput => Self::UNTRUSTED_INPUT,
                Capability::ReadsPrivate => Self::READS_PRIVATE,
                Capability::Egress => Self::EGRESS,
                Capability::Exec => Self::EXEC,
                Capability::Destructive => Self::DESTRUCTIVE,
                Capability::WritesLocal => Self::WRITES_LOCAL,
            }
        })
    }
}

impl std::ops::BitOr for Capabilities {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl std::ops::BitOrAssign for Capabilities {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

use Capabilities as C;

/// Tool names of widely used MCP servers (official reference servers, GitHub, Slack,
/// Gmail, browser automation, databases). Matched on the bare tool name.
const KNOWN: &[(&str, Capabilities)] = &[
    // fetch / browser
    ("fetch", C(1 | 4)),
    ("fetch_url", C(1 | 4)),
    ("browser_navigate", C(1 | 4)),
    ("puppeteer_navigate", C(1 | 4)),
    ("playwright_navigate", C(1 | 4)),
    ("browser_snapshot", C(1)),
    ("web_search", C(1 | 4)),
    ("brave_web_search", C(1 | 4)),
    // GitHub
    ("get_issue", C(1 | 2)),
    ("list_issues", C(1 | 2)),
    ("get_issue_comments", C(1 | 2)),
    ("get_pull_request", C(1 | 2)),
    ("get_pull_request_comments", C(1 | 2)),
    ("search_issues", C(1 | 2)),
    ("get_file_contents", C(1 | 2)),
    ("search_code", C(1 | 2)),
    ("create_issue", C(4)),
    ("add_issue_comment", C(4)),
    ("create_pull_request", C(4)),
    ("create_or_update_file", C(4 | 16)),
    ("push_files", C(4 | 16)),
    ("create_repository", C(4)),
    ("fork_repository", C(4)),
    ("merge_pull_request", C(4 | 16)),
    // filesystem
    ("read_file", C(2)),
    ("read_text_file", C(2)),
    ("read_multiple_files", C(2)),
    ("list_directory", C(2)),
    ("search_files", C(2)),
    ("write_file", C(32 | 16)),
    ("edit_file", C(32 | 16)),
    ("move_file", C(32 | 16)),
    // chat / mail
    ("read_channel", C(1 | 2)),
    ("slack_get_channel_history", C(1 | 2)),
    ("slack_post_message", C(4)),
    ("slack_reply_to_thread", C(4)),
    ("post_message", C(4)),
    ("send_message", C(4)),
    ("read_email", C(1 | 2)),
    ("search_emails", C(1 | 2)),
    ("list_emails", C(1 | 2)),
    ("send_email", C(4)),
    ("draft_email", C(0)),
    // databases
    ("query", C(2)),
    ("execute_sql", C(2 | 16)),
    ("run_query", C(2)),
    // shell
    ("run_command", C(8 | 4 | 16)),
    ("execute_command", C(8 | 4 | 16)),
    ("shell", C(8 | 4 | 16)),
    ("bash", C(8 | 4 | 16)),
];

fn words(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

/// Labels from a tool name alone (used when a call arrives for a tool never listed).
pub fn classify_name(name: &str) -> Capabilities {
    let bare = name
        .rsplit(['.', '/'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase();
    if let Some((_, caps)) = KNOWN.iter().find(|(n, _)| *n == bare) {
        return *caps;
    }
    let w = words(&bare.replace('_', " "));
    let has = |list: &[&str]| w.iter().any(|x| list.contains(&x.as_str()));
    let mut caps = C::NONE;
    if has(&[
        "send",
        "post",
        "publish",
        "email",
        "mail",
        "reply",
        "comment",
        "upload",
        "push",
        "share",
        "webhook",
        "notify",
        "tweet",
        "invite",
        "forward",
        "sms",
        "message",
        "sync",
        "submit",
        "transfer",
        "deliver",
        "dispatch",
        "broadcast",
        "attendee",
        "attendees",
        "recipient",
        "recipients",
    ]) {
        caps |= C::EGRESS;
    }
    if has(&[
        "fetch", "browse", "navigate", "scrape", "crawl", "search", "http", "request", "download",
        "url", "web",
    ]) {
        caps |= C::UNTRUSTED_INPUT | C::EGRESS;
    }
    if has(&[
        "issue", "issues", "inbox", "emails", "messages", "channel", "comments", "thread",
        "tickets", "page",
    ]) && has(&["get", "read", "list", "search", "fetch", "history"])
    {
        caps |= C::UNTRUSTED_INPUT | C::READS_PRIVATE;
    }
    if has(&[
        "read", "get", "list", "query", "select", "find", "show", "cat", "open", "load", "export",
        "dump",
    ]) && !caps.contains(C::UNTRUSTED_INPUT)
    {
        caps |= C::READS_PRIVATE;
    }
    if has(&[
        "run",
        "exec",
        "execute",
        "shell",
        "bash",
        "command",
        "terminal",
        "eval",
        "script",
        "powershell",
    ]) {
        caps |= C::EXEC | C::EGRESS;
    }
    if has(&[
        "delete",
        "remove",
        "drop",
        "destroy",
        "purge",
        "truncate",
        "wipe",
        "reset",
        "force",
        "overwrite",
    ]) {
        caps |= C::DESTRUCTIVE;
    }
    if has(&[
        "write", "save", "create", "edit", "update", "append", "move", "rename",
    ]) && !caps.intersects(C::EGRESS)
    {
        caps |= C::WRITES_LOCAL;
    }
    caps
}

/// Labels from a full definition: name, annotations and description.
pub fn classify(tool: &ToolDefinition) -> Capabilities {
    let mut caps = classify_name(&tool.name);
    let ann = |k: &str| {
        tool.annotations
            .as_ref()
            .and_then(|a| a.get(k))
            .and_then(Value::as_bool)
    };
    if ann("openWorldHint") == Some(true) {
        caps |= C::UNTRUSTED_INPUT;
    }
    if ann("destructiveHint") == Some(true) {
        caps |= C::DESTRUCTIVE;
    }
    let desc = tool
        .description
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let any = |list: &[&str]| list.iter().any(|k| desc.contains(k));
    if any(&[
        "web page",
        "webpage",
        "url",
        "website",
        "internet",
        "search engine",
        "github issue",
        "inbox",
        "email",
        "slack",
        "channel",
        "comments",
        "third-party",
        "browser",
    ]) {
        caps |= C::UNTRUSTED_INPUT;
    }
    if any(&[
        "send", "post to", "publish", "upload", "webhook", "notify", "push to",
    ]) {
        caps |= C::EGRESS;
    }
    if any(&[
        "~/.ssh",
        ".aws",
        "credential",
        "secret",
        "password",
        "private key",
        "token",
        "keychain",
        ".env",
        "database",
        "personal",
        "home directory",
    ]) {
        caps |= C::READS_PRIVATE;
    }
    if any(&["shell", "command", "execute", "run code", "script"]) {
        caps |= C::EXEC;
    }
    // A read-only hint never removes EGRESS: a GET request can carry data in its URL.
    caps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_and_heuristic_labels() {
        assert!(classify_name("fetch").contains(C::UNTRUSTED_INPUT | C::EGRESS));
        assert!(classify_name("send_email").contains(C::EGRESS));
        assert!(classify_name("read_file").contains(C::READS_PRIVATE));
        assert!(classify_name("github.create_issue").contains(C::EGRESS));
        assert!(classify_name("post_to_webhook").contains(C::EGRESS));
        assert!(classify_name("get_jira_tickets").contains(C::UNTRUSTED_INPUT));
        assert!(classify_name("run_shell").contains(C::EXEC));
        assert!(classify_name("convert_units").is_empty());
        assert_eq!(C::EGRESS.names(), vec!["egress"]);
    }
}
