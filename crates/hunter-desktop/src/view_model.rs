//! Pure view state derivation. This module has no GPU or window dependency,
//! so filtering, ordering and detail selection can be tested cheaply.

use hunter_core::{Fact, Finding, ScanReport, Severity, SourceKind, StartupEntry};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CategoryFilter {
    All,
    Findings,
    High,
    Medium,
    Low,
    Hidden,
    Temp,
    AccessDenied,
    Dll,
    Tasks,
    WindowsDir,
}

impl CategoryFilter {
    pub const ALL: &'static [Self] = &[
        Self::All,
        Self::Findings,
        Self::High,
        Self::Medium,
        Self::Low,
        Self::Hidden,
        Self::Temp,
        Self::AccessDenied,
        Self::Dll,
        Self::Tasks,
        Self::WindowsDir,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Findings => "有线索",
            Self::High => "高优先级",
            Self::Medium => "中优先级",
            Self::Low => "低优先级",
            Self::Hidden => "隐藏",
            Self::Temp => "临时目录",
            Self::AccessDenied => "拒绝访问",
            Self::Dll => "同目录 DLL",
            Self::Tasks => "计划任务",
            Self::WindowsDir => "Windows 根目录非系统程序",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Findings => "findings",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Hidden => "hidden",
            Self::Temp => "temp",
            Self::AccessDenied => "access_denied",
            Self::Dll => "dll_shadow",
            Self::Tasks => "scheduled_task",
            Self::WindowsDir => "windows_dir",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceFilter {
    All,
    Registry,
    Services,
    Tasks,
    Systemd,
    UnixScripts,
}

impl SourceFilter {
    pub const ALL: &'static [Self] = &[
        Self::All,
        Self::Registry,
        Self::Services,
        Self::Tasks,
        Self::Systemd,
        Self::UnixScripts,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "全部来源",
            Self::Registry => "注册表 / 启动文件夹",
            Self::Services => "自动服务",
            Self::Tasks => "计划任务",
            Self::Systemd => "systemd",
            Self::UnixScripts => "XDG / cron / 脚本",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Registry => "registry",
            Self::Services => "services",
            Self::Tasks => "tasks",
            Self::Systemd => "systemd",
            Self::UnixScripts => "unix_scripts",
        }
    }

    pub fn matches(self, source: SourceKind) -> bool {
        match self {
            Self::All => true,
            Self::Registry => matches!(
                source,
                SourceKind::RegistryRun | SourceKind::StartupFolder | SourceKind::Winlogon
            ),
            Self::Services => source == SourceKind::Service,
            Self::Tasks => source == SourceKind::ScheduledTask,
            Self::Systemd => matches!(
                source,
                SourceKind::SystemdService
                    | SourceKind::SystemdTimer
                    | SourceKind::SystemdActivation
            ),
            Self::UnixScripts => matches!(
                source,
                SourceKind::XdgAutostart
                    | SourceKind::Cron
                    | SourceKind::RcLocal
                    | SourceKind::SysVInit
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeFilter {
    All,
    User,
    System,
}

impl ScopeFilter {
    pub const ALL: &'static [Self] = &[Self::All, Self::User, Self::System];

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "全部范围",
            Self::User => "当前用户",
            Self::System => "系统",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::User => "user",
            Self::System => "system",
        }
    }

    pub fn matches(self, entry: &StartupEntry) -> bool {
        match self {
            Self::All => true,
            Self::User => entry.scope == hunter_core::Scope::User,
            Self::System => entry.scope == hunter_core::Scope::System,
        }
    }
}

#[derive(Debug, Clone)]
pub struct EntryRow {
    pub id: String,
    pub name: String,
    pub origin: String,
    pub source: String,
    pub scope: String,
    pub severity: Option<Severity>,
    pub flags: String,
}

#[derive(Debug, Clone)]
pub struct DetailFact {
    pub id: String,
    pub kind: String,
    pub summary: String,
    pub evidence: String,
}

#[derive(Debug, Clone)]
pub struct DetailFinding {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub summary: String,
    pub explanation: String,
    pub benign: Vec<String>,
    pub next_steps: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DetailView {
    pub id: String,
    pub name: String,
    pub description: String,
    pub source: String,
    pub scope: String,
    pub origin: String,
    pub command: String,
    pub metadata: Vec<(String, String)>,
    pub findings: Vec<DetailFinding>,
    pub facts: Vec<DetailFact>,
}

pub fn severity_of_entry(report: &ScanReport, entry_id: &str) -> Option<Severity> {
    report
        .findings_for(entry_id)
        .map(|finding| finding.severity)
        .max()
}

pub fn entry_flags(report: &ScanReport, entry_id: &str) -> Vec<&'static str> {
    let kinds = [
        ("path.hidden", "隐藏"),
        ("path.temp", "临时目录"),
        ("path.denied", "拒绝访问"),
        ("dll.sibling", "同目录 DLL"),
        ("task.hidden", "隐藏任务"),
        ("path.windows_dir", "Windows 根目录非系统程序"),
    ];
    kinds
        .iter()
        .filter(|(kind, _)| report.entry_flag(entry_id, kind))
        .map(|(_, label)| *label)
        .collect()
}

fn matches_category(report: &ScanReport, entry: &StartupEntry, filter: CategoryFilter) -> bool {
    match filter {
        CategoryFilter::All => true,
        CategoryFilter::Findings => report.findings_for(&entry.id).next().is_some(),
        CategoryFilter::High => report
            .findings_for(&entry.id)
            .any(|finding| finding.severity == Severity::High),
        CategoryFilter::Medium => report
            .findings_for(&entry.id)
            .any(|finding| finding.severity == Severity::Medium),
        CategoryFilter::Low => report
            .findings_for(&entry.id)
            .any(|finding| finding.severity == Severity::Low),
        CategoryFilter::Hidden => report.entry_flag(&entry.id, "path.hidden"),
        CategoryFilter::Temp => report.entry_flag(&entry.id, "path.temp"),
        CategoryFilter::AccessDenied => report.entry_flag(&entry.id, "path.denied"),
        CategoryFilter::Dll => report.entry_flag(&entry.id, "dll.sibling"),
        CategoryFilter::Tasks => {
            entry.source == SourceKind::ScheduledTask
                && report.findings_for(&entry.id).next().is_some()
        }
        CategoryFilter::WindowsDir => report.entry_flag(&entry.id, "path.windows_dir"),
    }
}

pub fn search_matches(report: &ScanReport, entry: &StartupEntry, query: &str) -> bool {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return true;
    }
    let mut searchable = format!(
        "{} {} {} {} {} {}",
        entry.id,
        entry.name,
        entry.origin,
        entry.launch.command_line,
        entry.source.label(),
        entry.scope.label()
    );
    for finding in report.findings_for(&entry.id) {
        searchable.push(' ');
        searchable.push_str(&finding.title);
        searchable.push(' ');
        searchable.push_str(&finding.rule_id);
    }
    searchable.to_lowercase().contains(&query)
}

pub fn build_rows(
    report: &ScanReport,
    category: CategoryFilter,
    source: SourceFilter,
    scope: ScopeFilter,
    query: &str,
) -> Vec<EntryRow> {
    let mut rows: Vec<(u8, EntryRow)> = report
        .entries
        .iter()
        .filter(|entry| {
            matches_category(report, entry, category)
                && source.matches(entry.source)
                && scope.matches(entry)
                && search_matches(report, entry, query)
        })
        .map(|entry| {
            let severity = severity_of_entry(report, &entry.id);
            let rank = match severity {
                Some(Severity::High) => 4,
                Some(Severity::Medium) => 3,
                Some(Severity::Low) => 2,
                Some(Severity::Info) => 1,
                None => 0,
            };
            (
                rank,
                EntryRow {
                    id: entry.id.clone(),
                    name: entry.name.clone(),
                    origin: entry.origin.clone(),
                    source: entry.source.label().to_string(),
                    scope: entry.scope.label().to_string(),
                    severity,
                    flags: entry_flags(report, &entry.id).join(" · "),
                },
            )
        })
        .collect();
    rows.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| left.1.id.cmp(&right.1.id))
    });
    rows.into_iter().map(|(_, row)| row).collect()
}

fn detail_fact(fact: &Fact) -> DetailFact {
    DetailFact {
        id: fact.id.clone(),
        kind: fact.kind.clone(),
        summary: fact.summary.clone(),
        evidence: fact.evidence.clone(),
    }
}

fn detail_finding(finding: &Finding) -> DetailFinding {
    DetailFinding {
        id: finding.id.clone(),
        rule_id: finding.rule_id.clone(),
        title: finding.title.clone(),
        severity: finding.severity,
        summary: finding.summary.clone(),
        explanation: finding.explanation.clone(),
        benign: finding.benign_explanations.clone(),
        next_steps: finding.next_steps.clone(),
    }
}

pub fn detail_for(report: &ScanReport, entry_id: &str) -> Option<DetailView> {
    let entry = report.entry(entry_id)?;
    let fact_order = |fact: &DetailFact| -> (u8, String) {
        let rank = match fact.kind.as_str() {
            "path.hidden"
            | "path.temp"
            | "path.denied"
            | "dll.sibling"
            | "task.hidden"
            | "task.high_privilege"
            | "task.repetition"
            | "task.encoded_command" => 0,
            "path.windows_dir" => 2,
            _ => 1,
        };
        (rank, fact.id.clone())
    };
    let mut facts: Vec<DetailFact> = report.facts_for(entry_id).map(detail_fact).collect();
    facts.sort_by_key(fact_order);
    Some(DetailView {
        id: entry.id.clone(),
        name: entry.name.clone(),
        description: entry.description.clone(),
        source: entry.source.label().to_string(),
        scope: entry.scope.label().to_string(),
        origin: entry.origin.clone(),
        command: entry.launch.command_line.clone(),
        metadata: entry
            .metadata
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
        findings: report.findings_for(entry_id).map(detail_finding).collect(),
        facts,
    })
}

pub fn initial_selection(report: &ScanReport) -> Option<String> {
    report
        .findings
        .first()
        .and_then(|finding| finding.entry_ids.first().cloned())
        .or_else(|| report.entries.first().map(|entry| entry.id.clone()))
}

pub fn report_markdown(report: &ScanReport) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "# Hunter 排查报告\n");
    let _ = writeln!(out, "- 平台：`{}`", report.platform);
    let _ = writeln!(
        out,
        "- 工具版本：{}；规则集：{}",
        report.tool_version, report.ruleset_version
    );
    let _ = writeln!(
        out,
        "- 启动项 {}；事实 {}；线索 {}；覆盖缺口 {}；Windows 根目录非系统程序 {}",
        report.summary.entries,
        report.summary.facts,
        report.summary.findings,
        report.summary.coverage_gaps,
        report.summary.windows_dir_entries
    );
    let _ = writeln!(
        out,
        "\n> 优先级只表示人工核对顺序，不代表恶意概率。本工具只读取配置与文件，没有执行或修改启动项。\n"
    );
    let _ = writeln!(out, "## 排查线索\n");
    for finding in &report.findings {
        let _ = writeln!(
            out,
            "### {} {}（{}，{}）\n",
            finding.id,
            md_cell(&finding.title),
            finding.severity.label(),
            finding.rule_id
        );
        let _ = writeln!(out, "- **摘要**：{}", md_cell(&finding.summary));
        let _ = writeln!(out, "- **依据**：{}", md_cell(&finding.explanation));
        let _ = writeln!(out, "- **启动项**：{}", finding.entry_ids.join("、"));
        let _ = writeln!(out, "- **证据编号**：{}", finding.fact_ids.join("、"));
        if !finding.benign_explanations.is_empty() {
            let _ = writeln!(
                out,
                "- **正常可能**：{}",
                md_cell(&finding.benign_explanations.join("；"))
            );
        }
        if !finding.next_steps.is_empty() {
            let _ = writeln!(
                out,
                "- **下一步**：{}",
                md_cell(&finding.next_steps.join("；"))
            );
        }
        let _ = writeln!(out);
    }
    let _ = writeln!(out, "## 启动项清单\n");
    let _ = writeln!(out, "| 编号 | 来源 | 范围 | 名称 | 标记 |");
    let _ = writeln!(out, "|---|---|---|---|---|");
    for entry in &report.entries {
        let flags = entry_flags(report, &entry.id).join("、");
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            entry.id,
            entry.source.label(),
            entry.scope.label(),
            md_cell(&entry.name),
            md_cell(&flags)
        );
    }
    let _ = writeln!(out, "\n## 覆盖情况\n");
    let _ = writeln!(out, "| 状态 | 来源 | 数量 | 说明 |");
    let _ = writeln!(out, "|---|---|---|---|");
    for coverage in &report.coverage {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} |",
            coverage.status.label(),
            md_cell(&coverage.source),
            coverage.checked,
            md_cell(&coverage.note)
        );
    }
    out
}

fn md_cell(text: &str) -> String {
    hunter_core::util::sanitize_text(text)
        .replace('|', "\\|")
        .replace('\n', "<br>")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_rank_orders_rows_high_first() {
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
    }

    #[test]
    fn unix_scripts_source_group_does_not_claim_systemd() {
        assert!(SourceFilter::UnixScripts.matches(SourceKind::Cron));
        assert!(SourceFilter::UnixScripts.matches(SourceKind::XdgAutostart));
        assert!(!SourceFilter::UnixScripts.matches(SourceKind::SystemdService));
    }
}
