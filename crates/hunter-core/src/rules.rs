use std::collections::BTreeSet;
use std::path::Path;

use serde::Serialize;
use serde_json::Value;

use crate::model::{Fact, Finding, ScanReport, Severity, StartupEntry};
use crate::probe::is_microsoft_publisher_name;
use crate::util::normalized_for_compare;

pub const RULESET_VERSION: &str = "2026.12.10";
pub const RULE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize)]
pub struct RuleInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    pub default_severity: Severity,
    pub description: &'static str,
}

pub const RULES: &[RuleInfo] = &[
    RuleInfo {
        id: "HUNTER-HIDDEN-001",
        title: "启动目标文件自身隐藏",
        category: "hidden",
        default_severity: Severity::High,
        description: "启动目标文件自身带 Windows 隐藏/系统属性，或 Unix 点前缀时按高优先级线索处理。目录隐藏不触发；受保护系统组件路径、登录环境点文件和 --exclude-hidden 指定的路径会排除。",
    },
    RuleInfo {
        id: "HUNTER-ACCESS-001",
        title: "启动目标或目录拒绝访问",
        category: "access_denied",
        default_severity: Severity::Medium,
        description: "已发现的启动项指向无法列举或读取属性的位置。这既是排查线索，也是扫描覆盖缺口。",
    },
    RuleInfo {
        id: "HUNTER-TEMP-001",
        title: "启动目标位于临时目录",
        category: "temp",
        default_severity: Severity::Medium,
        description: "解析链接后的启动目标落在系统或用户临时目录内。",
    },
    RuleInfo {
        id: "HUNTER-TEMP-002",
        title: "临时目录中的隐藏启动目标",
        category: "temp",
        default_severity: Severity::High,
        description: "同一启动目标文件同时位于临时目录且自身隐藏；仍可能有安装器、便携软件等正常来源。",
    },
    RuleInfo {
        id: "HUNTER-DLL-001",
        title: "同目录存在与导入同名的 DLL",
        category: "dll_shadow",
        default_severity: Severity::Medium,
        description: "PE 导入表请求某个 DLL，同目录又存在实际 PE 文件。只表示遮蔽候选，不表示该 DLL 已被加载。与启动目标同为有效签名且签名者一致的 DLL、有效 Microsoft 签名的 VC++ 运行库不列入。",
    },
    RuleInfo {
        id: "HUNTER-DLL-002",
        title: "同目录发现白加黑关注名单 DLL",
        category: "dll_watch",
        default_severity: Severity::Medium,
        description: "启动目标同目录出现内置银狐/游蛇等公开白加黑报告的 DLL 名称，或 --watch-dll 追加的名称。名称命中即告警，不要求出现在导入表；与启动目标同签名者或有效 Microsoft 签名的 VC++ 运行库不列入；仅表示候选，不代表 DLL 已加载或恶意。",
    },
    RuleInfo {
        id: "HUNTER-TASK-001",
        title: "计划任务包含可疑组合",
        category: "scheduled_task",
        default_severity: Severity::Medium,
        description: "隐藏任务、高权限、高频触发与脚本宿主、编码命令、临时路径等事实的组合。单项常见行为不直接升级；Microsoft 内置任务仅在真实来源和动作证据通过时按基线处理，强组合仍会触发。",
    },
    RuleInfo {
        id: "HUNTER-TASK-002",
        title: "计划任务被隐藏",
        category: "scheduled_task",
        default_severity: Severity::Low,
        description: "任务定义设置 Hidden=true；隐藏任务也可能由正常软件创建。Microsoft 内置任务仅在真实来源和动作证据通过时按基线处理。",
    },
];

pub fn catalog() -> &'static [RuleInfo] {
    RULES
}

pub fn evaluate(report: &ScanReport) -> Vec<Finding> {
    let mut findings = Vec::new();
    for entry in &report.entries {
        let facts: Vec<&Fact> = report.facts_for(&entry.id).collect();
        evaluate_entry(entry, &facts, &mut findings);
    }
    findings.sort_by(|left, right| {
        right
            .severity
            .cmp(&left.severity)
            .then_with(|| left.rule_id.cmp(&right.rule_id))
            .then_with(|| left.entry_ids.cmp(&right.entry_ids))
    });
    for (index, finding) in findings.iter_mut().enumerate() {
        finding.id = format!("K{:04}", index + 1);
    }
    findings
}

fn evaluate_entry(entry: &StartupEntry, facts: &[&Fact], findings: &mut Vec<Finding>) {
    let location = entry.origin.clone();

    let hidden = facts_of(facts, "path.hidden");
    if !hidden.is_empty() {
        findings.push(Finding {
            id: String::new(),
            rule_id: "HUNTER-HIDDEN-001".into(),
            rule_version: RULE_VERSION,
            title: "启动目标文件自身隐藏".into(),
            severity: Severity::High,
            category: "hidden".into(),
            entry_ids: vec![entry.id.clone()],
            fact_ids: fact_ids(&hidden),
            summary: format!("{} 的启动目标文件自身带隐藏或系统属性。", entry.name),
            explanation: "只把隐藏的目标文件自身作为高优先级排查线索。Windows 的 AppData、ProgramData、WindowsApps 等目录，以及 Unix 的 ~/.config、~/.local 等祖先目录即使带隐藏属性也不算；系统组件存储、用户指定的排除路径和常见登录环境点文件命中隐藏文件时只记录为非线索事实。高优先级不是恶意软件确诊。".into(),
            benign_explanations: vec![
                "系统组件、缓存目录或安装器有意使用隐藏/系统属性。".into(),
                "软件作者为了减少误删而隐藏辅助文件。".into(),
                "软件安装器或更新程序可能临时或有意隐藏自己的后台组件。".into(),
            ],
            next_steps: vec![
                "核对启动配置指向的程序是否确为用户安装且信任的软件。".into(),
                "在有离线副本的前提下检查该文件的签名和创建来源，不要直接运行或删除。".into(),
            ],
        });
    }

    let denied = facts_of(facts, "path.denied");
    if !denied.is_empty() {
        findings.push(Finding {
            id: String::new(),
            rule_id: "HUNTER-ACCESS-001".into(),
            rule_version: RULE_VERSION,
            title: "启动目标或目录拒绝访问".into(),
            severity: Severity::Medium,
            category: "access_denied".into(),
            entry_ids: vec![entry.id.clone()],
            fact_ids: fact_ids(&denied),
            summary: format!("{} 指向的位置无法由当前权限读取。", entry.name),
            explanation: "拒绝访问既可能来自正常的权限隔离，也可能掩盖文件内容；这里只能确认当前用户看不到，不能据此判断是否存在文件或是否恶意。".into(),
            benign_explanations: vec![
                "普通用户没有读取系统或受保护目录的权限。".into(),
                "文件已删除但上一层目录的权限不允许继续确认。".into(),
                "安全软件限制了对自身目录的读取。".into(),
            ],
            next_steps: vec![
                "先确认启动配置和程序来源，再决定是否请管理员在受控环境复核。".into(),
                "不要通过修改 ACL、提权执行或关闭安全软件来绕过读取限制。".into(),
            ],
        });
    }

    let temp = facts_of(facts, "path.temp");
    if !temp.is_empty() {
        let hidden_temp = !hidden.is_empty();
        let mut ids = fact_ids(&temp);
        if hidden_temp {
            ids.extend(fact_ids(&hidden));
        }
        findings.push(Finding {
            id: String::new(),
            rule_id: if hidden_temp {
                "HUNTER-TEMP-002".into()
            } else {
                "HUNTER-TEMP-001".into()
            },
            rule_version: RULE_VERSION,
            title: if hidden_temp {
                "临时目录中的隐藏启动目标".into()
            } else {
                "启动目标位于临时目录".into()
            },
            severity: if hidden_temp {
                Severity::High
            } else {
                Severity::Medium
            },
            category: "temp".into(),
            entry_ids: vec![entry.id.clone()],
            fact_ids: ids,
            summary: format!("{} 的启动目标位于临时目录。", entry.name),
            explanation: "临时目录中的程序经常被清理或替换，作为长期自启动位置并不常见。已按最终路径检查，避免只凭路径文本绕过。".into(),
            benign_explanations: vec![
                "软件安装器或便携程序把启动器暂存于临时目录。".into(),
                "开发环境、测试工具或更新程序有意这样配置。".into(),
            ],
            next_steps: vec![
                "确认该启动项由什么软件创建，以及对应更新或卸载流程。".into(),
                "若来源不明，保留原始文件和启动配置作为证据，先做静态检查。".into(),
            ],
        });
    }

    let siblings = facts_of(facts, "dll.sibling");
    let imported: Vec<&Fact> = siblings
        .iter()
        .copied()
        .filter(|fact| data_bool(fact, "imported") && !data_bool(fact, "builtin_watch"))
        .collect();
    if !imported.is_empty() {
        let exe_signed = facts_of(facts, "pe.signature")
            .iter()
            .any(|fact| data_str(fact, "signature") == Some("valid"));
        let bad_sibling = imported.iter().any(|fact| {
            matches!(
                data_str(fact, "signature"),
                Some("unsigned") | Some("invalid")
            )
        });
        let any_not_valid = imported
            .iter()
            .any(|fact| !matches!(data_str(fact, "signature"), Some("valid")));
        let severity = if exe_signed && bad_sibling {
            Severity::High
        } else if any_not_valid {
            Severity::Medium
        } else {
            Severity::Low
        };
        let names_vec = imported
            .iter()
            .filter_map(|fact| data_str(fact, "name"))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let names = if names_vec.len() > 8 {
            format!(
                "{} 等 {} 个同名文件",
                names_vec[..8].join("、"),
                names_vec.len()
            )
        } else {
            names_vec.join("、")
        };
        findings.push(Finding {
            id: String::new(),
            rule_id: "HUNTER-DLL-001".into(),
            rule_version: RULE_VERSION,
            title: "同目录存在与导入同名的 DLL".into(),
            severity,
            category: "dll_shadow".into(),
            entry_ids: vec![entry.id.clone()],
            fact_ids: fact_ids(&imported),
            summary: format!("{} 导入的 DLL 在同目录存在实际文件：{names}。", entry.name),
            explanation: "这是基于静态导入表和目录内容得到的遮蔽候选。与启动目标同为有效签名且签名者一致的 DLL、有效 Microsoft 签名的 VC++ 运行库已被过滤，不在此列表中。DLL 是否会被加载还取决于 PE 加载顺序、KnownDLLs、API Set、清单以及程序运行环境，本次没有执行启动程序。".into(),
            benign_explanations: vec![
                "应用程序可能有意自带依赖 DLL，并放在 EXE 同目录。".into(),
                "系统组件或受保护目录的正常 DLL 也可能与导入同名。".into(),
                "签名未知不等于未签名；离线环境可能无法完成吊销检查。".into(),
            ],
            next_steps: vec![
                "对照 DLL 的签名者、来源和安装记录，确认它是否属于该程序。".into(),
                "重点核对高优先级线索中的目录可写性和未签名/无效签名文件；在副本上进一步静态分析。".into(),
            ],
        });
    }
    let watched: Vec<&Fact> = siblings
        .iter()
        .copied()
        .filter(|fact| {
            data_bool(fact, "watched")
                && (data_bool(fact, "builtin_watch") || !data_bool(fact, "imported"))
        })
        .collect();
    if !watched.is_empty() {
        let names = watched
            .iter()
            .filter_map(|fact| data_str(fact, "name"))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join("、");
        let builtin_count = watched
            .iter()
            .filter(|fact| data_bool(fact, "builtin_watch"))
            .count();
        let builtin_unsigned_or_invalid = watched.iter().any(|fact| {
            data_bool(fact, "builtin_watch")
                && matches!(
                    data_str(fact, "signature"),
                    Some("unsigned") | Some("invalid")
                )
        });
        let all_builtin_signed_valid = builtin_count > 0
            && watched
                .iter()
                .filter(|fact| data_bool(fact, "builtin_watch"))
                .all(|fact| data_str(fact, "signature") == Some("valid"));
        let exe_signed = facts_of(facts, "pe.signature")
            .iter()
            .any(|fact| data_str(fact, "signature") == Some("valid"));
        let severity = if exe_signed && builtin_unsigned_or_invalid {
            Severity::High
        } else if builtin_count == watched.len() && all_builtin_signed_valid {
            Severity::Low
        } else {
            Severity::Medium
        };
        let list_label = if builtin_count == watched.len() {
            "内置银狐/游蛇等白加黑关注名单"
        } else if builtin_count == 0 {
            "自定义 --watch-dll 关注名单"
        } else {
            "内置与自定义 DLL 关注名单"
        };
        findings.push(Finding {
            id: String::new(),
            rule_id: "HUNTER-DLL-002".into(),
            rule_version: RULE_VERSION,
            title: "同目录发现白加黑关注名单 DLL".into(),
            severity,
            category: "dll_watch".into(),
            entry_ids: vec![entry.id.clone()],
            fact_ids: fact_ids(&watched),
            summary: format!("{} 所在目录存在{list_label}中的文件：{names}。", entry.name),
            explanation: "内置名称来自公开银狐/游蛇等白加黑报告中的同目录侧加载模块或被劫持 DLL，也包含 --watch-dll 追加的名称。规则只确认同目录存在可解析为 PE 的同名文件，不要求它出现在静态导入表中；动态加载、插件和延迟绑定都可能使用这种文件。与启动目标同为有效签名且签名者一致的 DLL、有效 Microsoft 签名的 VC++ 运行库已被过滤，不在此列表中。剩余内置名称命中且签名有效时降为低优先级，非有效签名通常为中，签名启动程序旁出现未签名/无效签名的内置同名 DLL 时为高；自定义关注名仍为中。名称命中只是排查线索，不代表 DLL 已加载或恶意。".into(),
            benign_explanations: vec![
                "合法软件、安装包或开源组件也会随程序附带 version.dll、libcurl.dll、libcef.dll、assimp 等同名 DLL。".into(),
                "程序可能通过 LoadLibrary、配置文件或运行时逻辑动态加载该 DLL。".into(),
                "攻击者可以随机化模块名，列表未覆盖的侧载 DLL 仍可能存在；有效签名也不等于文件一定安全。".into(),
            ],
            next_steps: vec![
                "核对同目录 DLL 的签名者、哈希、版本信息、创建时间及它是否属于该软件安装清单。".into(),
                "重点查看未签名/无效签名、与合法安装器不一致或位于用户可写目录的副本；保留样本与启动配置作为证据。".into(),
                "需要确认是否实际加载时，应在隔离环境用受控动态分析，不要直接在主机运行启动项。".into(),
            ],
        });
    }

    if entry.source == crate::model::SourceKind::ScheduledTask {
        evaluate_task(entry, facts, findings, &location);
    }
}

fn evaluate_task(
    entry: &StartupEntry,
    facts: &[&Fact],
    findings: &mut Vec<Finding>,
    location: &str,
) {
    let hidden = facts_of(facts, "task.hidden");
    let high = facts_of(facts, "task.high_privilege");
    let repeat = facts_of(facts, "task.repetition");
    let encoded = facts_of(facts, "task.encoded_command");
    let script_host = facts_of(facts, "task.action_script_host");
    let temp = facts_of(facts, "path.temp");
    let writable = facts_of(facts, "path.parent_writable");
    let in_windows = facts_of(facts, "path.windows_dir");
    let strong = !encoded.is_empty() || !temp.is_empty();
    let script_writable = !script_host.is_empty() && !writable.is_empty();
    let location_soft = !in_windows.is_empty();
    let _ = location_soft;
    // Built-in Microsoft tasks commonly use hidden + highest privileges for
    // maintenance. Suppress those weak combinations only when the task's real
    // source and its action components support the Microsoft baseline.
    // Strong indicators (temporary action, encoded command) still apply.
    let microsoft_baseline =
        is_verified_windows_builtin_task(entry, facts) || is_microsoft_update_task(entry, facts);

    let mut reasons: Vec<&'static str> = Vec::new();
    let mut involved: Vec<&Fact> = Vec::new();
    let mut qualifying = false;

    if !hidden.is_empty()
        && (!encoded.is_empty()
            || !temp.is_empty()
            || (!microsoft_baseline
                && (!high.is_empty() || !script_host.is_empty() || !writable.is_empty())))
    {
        qualifying = true;
        reasons.push("任务被隐藏");
        involved.extend(hidden.iter().copied());
        if !encoded.is_empty() {
            reasons.push("动作含编码命令");
            involved.extend(encoded.iter().copied());
        }
        if !temp.is_empty() {
            reasons.push("动作目标位于临时目录");
            involved.extend(temp.iter().copied());
        }
        if !high.is_empty() {
            reasons.push("任务以高权限运行");
            involved.extend(high.iter().copied());
        }
        if !script_host.is_empty() {
            reasons.push("使用脚本宿主或命令解释器");
            involved.extend(script_host.iter().copied());
        }
        if !writable.is_empty() {
            reasons.push("动作目录可由当前用户写入");
            involved.extend(writable.iter().copied());
        }
    }
    if !high.is_empty() && strong {
        qualifying = true;
        reasons.push("高权限配合编码命令或临时路径");
        involved.extend(high.iter().copied());
        involved.extend(encoded.iter().copied());
        involved.extend(temp.iter().copied());
    }
    if !repeat.is_empty() && (strong || script_writable) {
        qualifying = true;
        reasons.push("高频重复触发配合可疑动作特征");
        involved.extend(repeat.iter().copied());
        involved.extend(encoded.iter().copied());
        involved.extend(temp.iter().copied());
        involved.extend(script_host.iter().copied());
        involved.extend(writable.iter().copied());
    }
    if !high.is_empty() && script_writable && in_windows.is_empty() {
        qualifying = true;
        reasons.push("高权限运行可写目录中的脚本动作");
        involved.extend(high.iter().copied());
        involved.extend(script_host.iter().copied());
        involved.extend(writable.iter().copied());
    }

    let mut involved_ids: BTreeSet<String> = involved.iter().map(|fact| fact.id.clone()).collect();
    if qualifying {
        reasons.sort();
        reasons.dedup();
        let severity = if (!hidden.is_empty() || !high.is_empty()) && strong
            || (!repeat.is_empty() && !temp.is_empty())
        {
            Severity::High
        } else {
            Severity::Medium
        };
        findings.push(Finding {
            id: String::new(),
            rule_id: "HUNTER-TASK-001".into(),
            rule_version: RULE_VERSION,
            title: "计划任务包含可疑组合".into(),
            severity,
            category: "scheduled_task".into(),
            entry_ids: vec![entry.id.clone()],
            fact_ids: involved_ids.iter().cloned().collect(),
            summary: format!("计划任务「{}」同时具有：{}。", entry.name, reasons.join("；")),
            explanation: format!("这些事实来自任务定义：{location}。规则只说明它们组合在一起值得优先核对，不表示任务由攻击者创建。Microsoft 内置任务基线会核验真实任务来源、动作组件位置和有效 Microsoft 签名；未通过核验的任务仍会进入本规则。任务定义中的触发器和动作应结合软件来源一起判断。"),
            benign_explanations: vec![
                "软件使用隐藏任务避免打扰用户，例如后台更新或维护。".into(),
                "企业管理系统可能用高权限脚本部署更新或收集资产信息。".into(),
                "编码命令也可能只是启动器用来传递含空格或非 ASCII 字符的参数。".into(),
            ],
            next_steps: vec![
                "核对任务的注册路径、作者、创建时间和所属软件。".into(),
                "解码后的命令仅用于阅读；先确认脚本来源，再决定是否在隔离环境复核。".into(),
                "检查同一任务的其他动作和触发器，不要只根据一个字段下结论。".into(),
            ],
        });
    } else if !hidden.is_empty() && !microsoft_baseline {
        involved_ids.extend(hidden.iter().map(|fact| fact.id.clone()));
        findings.push(Finding {
            id: String::new(),
            rule_id: "HUNTER-TASK-002".into(),
            rule_version: RULE_VERSION,
            title: "计划任务被隐藏".into(),
            severity: Severity::Low,
            category: "scheduled_task".into(),
            entry_ids: vec![entry.id.clone()],
            fact_ids: involved_ids.into_iter().collect(),
            summary: format!("计划任务「{}」设置了隐藏标志。", entry.name),
            explanation: "隐藏的任务定义通常不会在普通任务列表视图中突出显示。许多软件安装器、更新器也会这样做。Microsoft 内置任务基线会核验真实任务来源、动作组件位置和有效 Microsoft 签名；未通过核验的任务仍会保留为低优先级候选。".into(),
            benign_explanations: vec![
                "软件安装器或更新器故意隐藏后台维护任务。".into(),
                "系统组件出于界面简洁而设置隐藏。".into(),
            ],
            next_steps: vec![
                "确认任务所属软件、动作路径及创建时间是否可解释。".into(),
            ],
        });
    }
}

fn canonical_task_path(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.starts_with('\\') {
        trimmed.to_string()
    } else {
        format!("\\{trimmed}")
    }
}

fn task_source_matches(entry: &StartupEntry, prefix: &str) -> bool {
    let task_path = canonical_task_path(&entry.name).to_ascii_lowercase();
    if !task_path.starts_with(prefix) {
        return false;
    }
    match entry.metadata.get("task.source").map(String::as_str) {
        Some("tasks_directory") => entry
            .metadata
            .get("task.source_relative")
            .map(|relative| canonical_task_path(relative).to_ascii_lowercase())
            .is_some_and(|relative| relative.starts_with(prefix) && relative == task_path),
        Some("schtasks") => true,
        _ => false,
    }
}

fn is_verified_windows_builtin_task(entry: &StartupEntry, facts: &[&Fact]) -> bool {
    if !task_source_matches(entry, "\\microsoft\\windows\\") {
        return false;
    }
    if !facts_of(facts, "task.action_script_host").is_empty() {
        return false;
    }
    if !com_handlers_resolved(entry) {
        return false;
    }
    let targets: BTreeSet<String> = entry
        .launch
        .targets
        .iter()
        .map(|target| normalized_for_compare(Path::new(&target.path)))
        .collect();
    if targets.is_empty() {
        return false;
    }
    let signatures = facts_of(facts, "pe.signature");
    targets.iter().all(|target| {
        let matching: Vec<_> = signatures
            .iter()
            .filter(|fact| {
                data_str(fact, "path")
                    .is_some_and(|path| normalized_for_compare(Path::new(path)) == *target)
            })
            .collect();
        !matching.is_empty()
            && matching.iter().all(|fact| {
                data_str(fact, "signature") == Some("valid")
                    && data_str(fact, "signer").is_some_and(is_microsoft_publisher_name)
                    && data_bool(fact, "microsoft_install_location")
            })
    })
}

fn com_handlers_resolved(entry: &StartupEntry) -> bool {
    let declared = entry
        .metadata
        .get("task.com_handlers")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    if declared == 0 {
        return true;
    }
    entry
        .metadata
        .get("task.com_handler_targets")
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|resolved| resolved == declared)
}

fn is_microsoft_update_task(entry: &StartupEntry, facts: &[&Fact]) -> bool {
    if !task_source_matches(entry, "\\microsoft\\") {
        return false;
    }
    if !facts_of(facts, "task.action_script_host").is_empty() {
        return false;
    }
    if !com_handlers_resolved(entry) {
        return false;
    }
    if !entry
        .metadata
        .get("task.author")
        .is_some_and(|author| author.trim().to_ascii_lowercase().starts_with("microsoft"))
    {
        return false;
    }
    let targets: BTreeSet<String> = entry
        .launch
        .targets
        .iter()
        .map(|target| normalized_for_compare(Path::new(&target.path)))
        .collect();
    if targets.is_empty() {
        return false;
    }
    let signatures = facts_of(facts, "pe.signature");
    targets.iter().all(|target| {
        let matching: Vec<_> = signatures
            .iter()
            .filter(|fact| {
                data_str(fact, "path")
                    .is_some_and(|path| normalized_for_compare(Path::new(path)) == *target)
            })
            .collect();
        !matching.is_empty()
            && matching.iter().all(|fact| {
                data_str(fact, "signature") == Some("valid")
                    && data_str(fact, "signer").is_some_and(is_microsoft_publisher_name)
                    && data_bool(fact, "microsoft_install_location")
            })
    })
}

fn data_str<'a>(fact: &'a Fact, key: &str) -> Option<&'a str> {
    fact.data.get(key).and_then(Value::as_str)
}

fn data_bool(fact: &Fact, key: &str) -> bool {
    fact.data.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn facts_of<'a>(facts: &[&'a Fact], kind: &str) -> Vec<&'a Fact> {
    facts
        .iter()
        .copied()
        .filter(|fact| fact.kind == kind)
        .collect()
}

fn fact_ids(items: &[&Fact]) -> Vec<String> {
    items.iter().map(|fact| fact.id.clone()).collect()
}
