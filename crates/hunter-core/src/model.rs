use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::REPORT_SCHEMA_VERSION;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "信息",
            Self::Low => "低",
            Self::Medium => "中",
            Self::High => "高",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "info" => Ok(Self::Info),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            _ => Err(format!("未知优先级：{value}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    RegistryRun,
    StartupFolder,
    Winlogon,
    Service,
    ScheduledTask,
    SystemdService,
    SystemdTimer,
    SystemdActivation,
    XdgAutostart,
    Cron,
    RcLocal,
    SysVInit,
}

impl SourceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::RegistryRun => "注册表 Run",
            Self::StartupFolder => "启动文件夹",
            Self::Winlogon => "Winlogon",
            Self::Service => "自动服务",
            Self::ScheduledTask => "计划任务",
            Self::SystemdService => "systemd 服务",
            Self::SystemdTimer => "systemd 定时器",
            Self::SystemdActivation => "systemd 激活单元",
            Self::XdgAutostart => "XDG 自启动",
            Self::Cron => "cron",
            Self::RcLocal => "rc.local",
            Self::SysVInit => "SysV 启动脚本",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    System,
    User,
    Unknown,
}

impl Scope {
    pub fn label(self) -> &'static str {
        match self {
            Self::System => "系统",
            Self::User => "当前用户",
            Self::Unknown => "未知",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetRole {
    Executable,
    Script,
    Module,
    Command,
}

impl TargetRole {
    pub fn label(self) -> &'static str {
        match self {
            Self::Executable => "可执行文件",
            Self::Script => "脚本",
            Self::Module => "DLL/模块",
            Self::Command => "命令",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchTarget {
    /// Raw path text as it can be shown to the user and resolved for probing.
    pub path: String,
    pub role: TargetRole,
    /// How this target was obtained, e.g. "ImagePath" or "import".
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchSpec {
    #[serde(default)]
    pub command_line: String,
    #[serde(default)]
    pub executable: Option<String>,
    #[serde(default)]
    pub arguments: Vec<String>,
    #[serde(default)]
    pub working_directory: Option<String>,
    #[serde(default)]
    pub targets: Vec<LaunchTarget>,
}

impl LaunchSpec {
    pub fn add_target(
        &mut self,
        path: impl Into<String>,
        role: TargetRole,
        reason: impl Into<String>,
    ) {
        let path = path.into();
        if path.trim().is_empty() {
            return;
        }
        if self
            .targets
            .iter()
            .any(|t| t.path.eq_ignore_ascii_case(&path) && t.role == role)
        {
            return;
        }
        self.targets.push(LaunchTarget {
            path,
            role,
            reason: reason.into(),
        });
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupEntry {
    pub id: String,
    pub source: SourceKind,
    pub scope: Scope,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Human-readable provenance: registry key/value, file path, task path...
    pub origin: String,
    /// Whether the collector established that this item is enabled at boot.
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub launch: LaunchSpec,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fact {
    pub id: String,
    pub entry_id: Option<String>,
    /// Stable dotted identifier consumed by the rule engine and filters.
    pub kind: String,
    pub summary: String,
    /// Where this observation came from (registration location or filesystem).
    pub evidence: String,
    /// Machine-readable payload; currently findings rely mostly on `kind`.
    #[serde(default)]
    pub data: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub rule_version: u32,
    pub title: String,
    pub severity: Severity,
    pub category: String,
    #[serde(default)]
    pub entry_ids: Vec<String>,
    #[serde(default)]
    pub fact_ids: Vec<String>,
    pub summary: String,
    pub explanation: String,
    #[serde(default)]
    pub benign_explanations: Vec<String>,
    #[serde(default)]
    pub next_steps: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    Complete,
    Partial,
    Unavailable,
}

impl CoverageStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Complete => "已检查",
            Self::Partial => "部分检查",
            Self::Unavailable => "未能检查",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Coverage {
    pub source: String,
    #[serde(default = "default_true")]
    pub important: bool,
    pub status: CoverageStatus,
    pub checked: usize,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportSummary {
    pub entries: usize,
    pub facts: usize,
    pub findings: usize,
    pub coverage_gaps: usize,
    pub by_severity: BTreeMap<String, usize>,
    pub windows_dir_entries: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: u32,
    pub tool: String,
    pub tool_version: String,
    pub generated_at_unix: u64,
    pub platform: String,
    #[serde(default)]
    pub ruleset_version: String,
    pub entries: Vec<StartupEntry>,
    pub facts: Vec<Fact>,
    pub findings: Vec<Finding>,
    pub coverage: Vec<Coverage>,
    pub summary: ReportSummary,
}

impl ScanReport {
    pub fn empty(platform: impl Into<String>, generated_at_unix: u64) -> Self {
        let mut report = Self {
            schema_version: REPORT_SCHEMA_VERSION,
            tool: crate::TOOL_NAME.to_string(),
            tool_version: crate::TOOL_VERSION.to_string(),
            generated_at_unix,
            platform: platform.into(),
            ruleset_version: crate::rules::RULESET_VERSION.to_string(),
            entries: Vec::new(),
            facts: Vec::new(),
            findings: Vec::new(),
            coverage: Vec::new(),
            summary: ReportSummary {
                entries: 0,
                facts: 0,
                findings: 0,
                coverage_gaps: 0,
                by_severity: BTreeMap::new(),
                windows_dir_entries: 0,
            },
        };
        report.refresh_summary();
        report
    }

    pub fn refresh_summary(&mut self) {
        let mut by_severity = BTreeMap::new();
        for severity in [
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ] {
            let count = self
                .findings
                .iter()
                .filter(|finding| finding.severity == severity)
                .count();
            if count > 0 {
                by_severity.insert(severity.as_str().to_string(), count);
            }
        }
        let windows_ids: std::collections::BTreeSet<&str> = self
            .facts
            .iter()
            .filter(|fact| fact.kind == "path.windows_dir")
            .filter_map(|fact| fact.entry_id.as_deref())
            .collect();
        self.summary = ReportSummary {
            entries: self.entries.len(),
            facts: self.facts.len(),
            findings: self.findings.len(),
            coverage_gaps: self
                .coverage
                .iter()
                .filter(|coverage| coverage.status != CoverageStatus::Complete)
                .count(),
            by_severity,
            windows_dir_entries: windows_ids.len(),
        };
    }

    pub fn findings_for(&self, entry_id: &str) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(move |finding| finding.entry_ids.iter().any(|id| id == entry_id))
    }

    pub fn facts_for(&self, entry_id: &str) -> impl Iterator<Item = &Fact> {
        self.facts
            .iter()
            .filter(move |fact| fact.entry_id.as_deref() == Some(entry_id))
    }

    pub fn entry(&self, id: &str) -> Option<&StartupEntry> {
        self.entries.iter().find(|entry| entry.id == id)
    }

    pub fn entry_flag(&self, entry_id: &str, kind: &str) -> bool {
        self.facts
            .iter()
            .any(|fact| fact.entry_id.as_deref() == Some(entry_id) && fact.kind == kind)
    }
}

/// An observation emitted by a collector before fact IDs are assigned.
#[derive(Debug, Clone)]
pub struct EntryFact {
    pub kind: String,
    pub summary: String,
    pub evidence: String,
    pub data: Value,
}

impl EntryFact {
    pub fn new(
        kind: impl Into<String>,
        summary: impl Into<String>,
        evidence: impl Into<String>,
    ) -> Self {
        Self {
            kind: kind.into(),
            summary: summary.into(),
            evidence: evidence.into(),
            data: Value::Null,
        }
    }

    pub fn with_data(mut self, data: Value) -> Self {
        self.data = data;
        self
    }
}

#[derive(Debug, Clone)]
pub struct CollectedEntry {
    pub entry: StartupEntry,
    pub facts: Vec<EntryFact>,
}

impl CollectedEntry {
    pub fn new(entry: StartupEntry) -> Self {
        Self {
            entry,
            facts: Vec::new(),
        }
    }

    pub fn with_fact(mut self, fact: EntryFact) -> Self {
        self.facts.push(fact);
        self
    }
}

#[derive(Debug, Clone, Default)]
pub struct Collection {
    pub entries: Vec<CollectedEntry>,
    pub coverage: Vec<Coverage>,
}

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub watch_dlls: Vec<String>,
    /// Extra files/directories to exclude from hidden-file suspicion.
    pub excluded_hidden_paths: Vec<std::path::PathBuf>,
}

impl Collection {
    pub fn extend(&mut self, mut other: Collection) {
        self.entries.append(&mut other.entries);
        self.coverage.append(&mut other.coverage);
    }
}
