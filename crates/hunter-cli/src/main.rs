use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use hunter_core::rules;
use hunter_core::util::sanitize_text;
use hunter_core::{CoverageStatus, Finding, ScanOptions, ScanReport, Severity, SourceKind, scan};

#[derive(Parser)]
#[command(
    name = "hunter-cli",
    version,
    about = "Hunter：只读的自启动排查工具",
    long_about = "扫描 Windows 或 Linux 的自启动项，给出可核对的证据和排查线索。不会执行、删除或修改任何启动配置。"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 扫描当前机器的自启动项
    Scan(ScanArgs),
    /// 查看内置规则目录
    Rules {
        #[arg(long, value_enum, default_value_t = RulesFormat::Text)]
        format: RulesFormat,
    },
    /// 查看内置白加黑 DLL 关注名单
    Watchlist {
        #[arg(long, value_enum, default_value_t = RulesFormat::Text)]
        format: RulesFormat,
    },
    /// 让可选 AI 解释已保存的报告（需显式提供端点和模型）
    Ask(AskArgs),
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Table,
    Json,
    Markdown,
}

#[derive(Clone, Copy, ValueEnum)]
enum RulesFormat {
    Text,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum SeverityArg {
    Info,
    Low,
    Medium,
    High,
}

impl From<SeverityArg> for Severity {
    fn from(value: SeverityArg) -> Self {
        match value {
            SeverityArg::Info => Severity::Info,
            SeverityArg::Low => Severity::Low,
            SeverityArg::Medium => Severity::Medium,
            SeverityArg::High => Severity::High,
        }
    }
}

#[derive(Args, Clone)]
struct ScanArgs {
    /// 输出格式
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    format: OutputFormat,
    /// 同时把报告写入文件
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// 额外关注同目录中的 DLL 名称（仅文件名，可重复）
    #[arg(long = "watch-dll", value_name = "NAME")]
    watch_dll: Vec<String>,
    /// 找到不低于此优先级的线索时返回退出码 1
    #[arg(long, value_enum)]
    fail_on: Option<SeverityArg>,
    /// 重要来源未完整检查时返回退出码 3
    #[arg(long)]
    require_complete: bool,
    /// 该文件或目录下的隐藏目标文件不作为隐藏线索（可重复）
    #[arg(long = "exclude-hidden", value_name = "PATH")]
    exclude_hidden: Vec<PathBuf>,
    /// 只显示某一类别的线索（隐藏、临时目录等）；windows_dir 显示 Windows 根目录非系统可执行程序清单
    #[arg(long, value_name = "CATEGORY")]
    filter: Option<String>,
}

#[derive(Args, Clone)]
struct AskArgs {
    /// 由 hunter-cli scan --format json --output 保存的报告
    #[arg(long)]
    report: PathBuf,
    /// 要问 AI 的问题
    #[arg(long)]
    question: String,
    /// OpenAI 兼容端点，例如 https://example.test/v1 或 http://127.0.0.1:11434/v1
    #[arg(long, env = "HUNTER_AI_ENDPOINT")]
    endpoint: String,
    /// 模型名称
    #[arg(long, env = "HUNTER_AI_MODEL")]
    model: String,
    /// API 密钥；建议从环境变量 HUNTER_AI_API_KEY 提供，不会写入报告
    #[arg(long, env = "HUNTER_AI_API_KEY", hide_env_values = true)]
    api_key: Option<String>,
    /// 发送前先打印脱敏后的确切上下文并等待确认
    #[arg(long)]
    preview: bool,
    /// 保留路径和账户等身份信息，仅移除凭据
    #[arg(long)]
    detailed: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan(args) => run_scan(args),
        Command::Rules { format } => {
            print_rules(format);
            ExitCode::SUCCESS
        }
        Command::Watchlist { format } => {
            print_watchlist(format);
            ExitCode::SUCCESS
        }
        Command::Ask(args) => run_ask(args),
    }
}

fn run_scan(args: ScanArgs) -> ExitCode {
    let options = ScanOptions {
        watch_dlls: args.watch_dll.clone(),
        excluded_hidden_paths: args.exclude_hidden.clone(),
    };
    let report = scan(&options);
    let rendered = match args.format {
        OutputFormat::Table => render_table(&report, args.filter.as_deref()),
        OutputFormat::Json => match serde_json::to_string_pretty(&report) {
            Ok(json) => format!("{json}\n"),
            Err(error) => {
                eprintln!("无法序列化报告：{error}");
                return ExitCode::from(4);
            }
        },
        OutputFormat::Markdown => render_markdown(&report, args.filter.as_deref()),
    };
    print!("{rendered}");
    if let Some(path) = &args.output {
        if let Err(error) = fs::write(path, &rendered) {
            eprintln!("无法写入 {}：{error}", path.display());
            return ExitCode::from(4);
        }
        eprintln!("报告已保存：{}", path.display());
    }

    if args.require_complete
        && report
            .coverage
            .iter()
            .any(|coverage| coverage.important && coverage.status != CoverageStatus::Complete)
    {
        return ExitCode::from(3);
    }
    if let Some(threshold) = args.fail_on {
        let threshold: Severity = threshold.into();
        if report
            .findings
            .iter()
            .any(|finding| finding.severity >= threshold)
        {
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_ask(args: AskArgs) -> ExitCode {
    let text = match fs::read_to_string(&args.report) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("无法读取 {}：{error}", args.report.display());
            return ExitCode::from(4);
        }
    };
    let report: ScanReport = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("不是有效的 Hunter 报告：{error}");
            return ExitCode::from(4);
        }
    };
    let privacy = if args.detailed {
        hunter_ai::Privacy::Detailed
    } else {
        hunter_ai::Privacy::Standard
    };
    let selection = hunter_ai::ContextSelection::default();
    let pack = hunter_ai::build_context(&report, &selection, privacy);
    if args.preview {
        println!(
            "=== 即将发送的确切内容 ===\n{}\n=== 内容结束 ===",
            hunter_ai::request_preview(&pack, &args.question)
        );
        if !confirm_send() {
            eprintln!("已取消，没有发送任何内容。");
            return ExitCode::from(5);
        }
    }
    let config = hunter_ai::ProviderConfig {
        endpoint: args.endpoint,
        model: args.model,
        api_key: args.api_key,
        timeout_seconds: 120,
    };
    let cancel = std::sync::atomic::AtomicBool::new(false);
    match hunter_ai::ask(&config, &pack, &args.question, &cancel) {
        Ok(advice) => {
            println!("{}", sanitize_text(&advice.content));
            if advice.cited_fact_ids.is_empty() {
                println!(
                    "\n注意：回答没有引用任何已提供的证据编号，应视为模型建议而非已验证结论。"
                );
            }
            if !advice.unknown_fact_ids.is_empty() {
                println!(
                    "\n注意：回答引用了未提供的编号：{}。这些引用无法核对。",
                    advice.unknown_fact_ids.join(", ")
                );
            }
            println!("\nAI 内容只是独立建议，不会修改本地报告或规则结论。");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("AI 请求失败：{error}");
            ExitCode::from(6)
        }
    }
}

fn confirm_send() -> bool {
    use std::io::{BufRead, Write};
    print!("确认发送以上内容？[y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn print_rules(format: RulesFormat) {
    match format {
        RulesFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(rules::catalog()).unwrap_or_else(|_| "[]".into())
            );
        }
        RulesFormat::Text => {
            println!(
                "Hunter 规则集 {}（规则版本 {}）",
                rules::RULESET_VERSION,
                rules::RULE_VERSION
            );
            println!("优先级表示人工核对顺序，不表示恶意概率。\n");
            for rule in rules::catalog() {
                println!(
                    "{}  [{} / {}]\n  {}\n",
                    rule.id,
                    rule.default_severity.label(),
                    rule.category,
                    rule.description
                );
            }
        }
    }
}

fn print_watchlist(format: RulesFormat) {
    match format {
        RulesFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(hunter_core::watchlist::BUILTIN_WATCH_DLLS)
                    .unwrap_or_else(|_| "[]".into())
            );
        }
        RulesFormat::Text => {
            println!(
                "Hunter 内置 DLL 关注名单（{} 项；规则集 {}）",
                hunter_core::watchlist::BUILTIN_WATCH_DLLS.len(),
                rules::RULESET_VERSION
            );
            println!(
                "启动目标同目录出现同名可解析 PE 文件时产生 HUNTER-DLL-002（按签名评为低/中/高优先级）。\n与启动目标同为有效签名且签名者一致的 DLL 不列出；名字命中不等于 DLL 被加载或恶意。\n合法软件也可能随附同名 DLL。--watch-dll 只追加名称。\n"
            );
            for item in hunter_core::watchlist::BUILTIN_WATCH_DLLS {
                println!(
                    "{}  [{} · {}]\n  {}\n",
                    item.name, item.class, item.source, item.usage
                );
            }
        }
    }
}

fn format_time(unix: u64) -> String {
    let seconds = unix % 60;
    let minutes = (unix / 60) % 60;
    let hours = (unix / 3600) % 24;
    let days = (unix / 86400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02} {hours:02}:{minutes:02}:{seconds:02} UTC")
}

fn render_table(report: &ScanReport, filter: Option<&str>) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Hunter {} | {} | {}",
        report.tool_version,
        report.platform,
        format_time(report.generated_at_unix)
    );
    let _ = writeln!(
        out,
        "启动项 {} | 事实 {} | 线索 {} | 覆盖缺口 {} | Windows 根目录非系统程序 {}",
        report.summary.entries,
        report.summary.facts,
        report.summary.findings,
        report.summary.coverage_gaps,
        report.summary.windows_dir_entries
    );
    let _ = writeln!(
        out,
        "优先级只表示核对顺序，不代表恶意概率；没有运行、删除或修改任何启动项。\n"
    );
    let findings: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|finding| filter.is_none_or(|category| finding.category == category))
        .collect();
    if filter == Some("windows_dir") {
        let _ = writeln!(
            out,
            "== Windows 根目录中的非系统可执行程序（不含子目录） ==\n"
        );
    } else if !findings.is_empty() {
        let _ = writeln!(out, "== 排查线索 ==\n");
        for finding in &findings {
            let _ = writeln!(
                out,
                "[{}] {}  {}  ({})",
                finding.severity.label(),
                finding.id,
                sanitize_text(&finding.title),
                finding.rule_id
            );
            let _ = writeln!(out, "  启动项：{}", finding.entry_ids.join(", "));
            let _ = writeln!(out, "  摘要：{}", sanitize_text(&finding.summary));
            let _ = writeln!(out, "  依据：{}", sanitize_text(&finding.explanation));
            if !finding.benign_explanations.is_empty() {
                let _ = writeln!(
                    out,
                    "  正常可能：{}",
                    finding
                        .benign_explanations
                        .iter()
                        .map(|value| sanitize_text(value))
                        .collect::<Vec<_>>()
                        .join("；")
                );
            }
            let _ = writeln!(out, "  证据编号：{}\n", finding.fact_ids.join(", "));
        }
    } else if filter.is_none() {
        let _ = writeln!(out, "== 未发现需要优先核对的线索 ==\n");
        let _ = writeln!(out, "这不等同于系统干净；请同时阅读下方覆盖情况。\n");
    }

    let entries: Vec<_> = report
        .entries
        .iter()
        .filter(|entry| {
            filter.is_none_or(|category| {
                if category == "windows_dir" {
                    report.entry_flag(&entry.id, "path.windows_dir")
                } else {
                    findings.iter().any(|finding| {
                        finding.category == category && finding.entry_ids.contains(&entry.id)
                    })
                }
            })
        })
        .collect();
    if !entries.is_empty() {
        let _ = writeln!(out, "== 启动项清单 ==\n");
        for entry in entries {
            let flags = entry_flags(report, &entry.id);
            let _ = writeln!(
                out,
                "{}  [{}] {} {}{}",
                entry.id,
                source_label(entry.source),
                sanitize_text(&entry.name),
                entry.scope.label(),
                if flags.is_empty() {
                    String::new()
                } else {
                    format!("  标记：{flags}")
                }
            );
            let _ = writeln!(out, "      来源：{}", sanitize_text(&entry.origin));
            if !entry.launch.command_line.is_empty() {
                let command = sanitize_text(&entry.launch.command_line).replace(['\n', '\t'], " ");
                let command: String = if command.chars().count() > 150 {
                    format!("{}…", command.chars().take(150).collect::<String>())
                } else {
                    command
                };
                let _ = writeln!(out, "      命令：{command}");
            }
        }
        let _ = writeln!(out);
    }
    let _ = writeln!(out, "== 覆盖情况 ==\n");
    for coverage in &report.coverage {
        let _ = writeln!(
            out,
            "{} {}{}：{}",
            coverage.status.label(),
            coverage.source,
            if coverage.important {
                "（重要）"
            } else {
                ""
            },
            sanitize_text(&coverage.note)
        );
    }
    if report
        .coverage
        .iter()
        .any(|coverage| coverage.status != CoverageStatus::Complete)
    {
        let _ = writeln!(
            out,
            "\n注意：扫描结果不完整。未能检查的位置不能视为没有问题。"
        );
    }
    out
}

fn source_label(source: SourceKind) -> &'static str {
    source.label()
}

fn entry_flags(report: &ScanReport, entry_id: &str) -> String {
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
        .filter(|(kind, _)| {
            report
                .facts
                .iter()
                .any(|fact| fact.entry_id.as_deref() == Some(entry_id) && fact.kind == *kind)
        })
        .map(|(_, label)| *label)
        .collect::<Vec<_>>()
        .join("、")
}

fn md(text: &str) -> String {
    sanitize_text(text)
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('`', "\\`")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\n', "<br>")
}

fn render_markdown(report: &ScanReport, filter: Option<&str>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Hunter 排查报告\n");
    let _ = writeln!(
        out,
        "- 时间：{}（UTC）",
        format_time(report.generated_at_unix)
    );
    let _ = writeln!(out, "- 平台：`{}`", md(&report.platform));
    let _ = writeln!(
        out,
        "- 工具版本：{}，规则集 {}",
        report.tool_version, report.ruleset_version
    );
    let _ = writeln!(
        out,
        "- 启动项 {}，事实 {}，线索 {}，覆盖缺口 {}",
        report.summary.entries,
        report.summary.facts,
        report.summary.findings,
        report.summary.coverage_gaps
    );
    let _ = writeln!(
        out,
        "\n> 优先级只表示人工核对顺序，不代表恶意概率。Hunter 只读取现有配置和文件，没有执行、删除或修改任何启动项。\n"
    );
    let findings: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| filter.is_none_or(|category| finding.category == category))
        .collect();
    let _ = writeln!(out, "## 排查线索\n");
    if findings.is_empty() {
        let _ = writeln!(
            out,
            "没有符合当前筛选的线索。这不等于没有风险，请查看覆盖情况。\n"
        );
    }
    for finding in &findings {
        let _ = writeln!(
            out,
            "### {} {}（{}，{}）\n",
            finding.id,
            md(&finding.title),
            finding.severity.label(),
            finding.rule_id
        );
        let _ = writeln!(out, "- **摘要**：{}", md(&finding.summary));
        let _ = writeln!(out, "- **依据**：{}", md(&finding.explanation));
        let _ = writeln!(out, "- **启动项**：{}", finding.entry_ids.join("、"));
        let _ = writeln!(out, "- **事实编号**：{}", finding.fact_ids.join("、"));
        if !finding.benign_explanations.is_empty() {
            let _ = writeln!(
                out,
                "- **正常可能**：{}",
                md(&finding.benign_explanations.join("；"))
            );
        }
        if !finding.next_steps.is_empty() {
            let _ = writeln!(out, "- **下一步**：{}", md(&finding.next_steps.join("；")));
        }
        let _ = writeln!(out);
    }
    let entries: Vec<_> = report
        .entries
        .iter()
        .filter(|entry| {
            filter.is_none_or(|category| {
                if category == "windows_dir" {
                    report.entry_flag(&entry.id, "path.windows_dir")
                } else {
                    findings.iter().any(|finding| {
                        finding.category == category && finding.entry_ids.contains(&entry.id)
                    })
                }
            })
        })
        .collect();
    let _ = writeln!(out, "## 启动项清单\n");
    let _ = writeln!(out, "| 编号 | 来源 | 范围 | 名称 | 标记 | 原始位置 |");
    let _ = writeln!(out, "|---|---|---|---|---|---|");
    for entry in entries {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} |",
            entry.id,
            source_label(entry.source),
            entry.scope.label(),
            md(&entry.name),
            md(&entry_flags(report, &entry.id)),
            md(&entry.origin)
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
            md(&coverage.source),
            coverage.checked,
            md(&coverage.note)
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_untrusted_markdown() {
        let value = md("ok | <script> `x`\nnext");
        assert!(value.contains("\\|"));
        assert!(value.contains("&lt;script&gt;"));
        assert!(!value.contains("<script>"));
        assert!(value.contains("<br>"));
    }

    #[test]
    fn formats_known_timestamp() {
        assert_eq!(format_time(0), "1970-01-01 00:00:00 UTC");
    }
}
