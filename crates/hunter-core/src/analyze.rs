use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::Mutex;

use serde_json::json;

use crate::collectors::collect_current;
use crate::model::{
    Collection, EntryFact, Fact, ScanOptions, ScanReport, StartupEntry, TargetRole,
};
use crate::probe::{
    DllCandidate, EnvironmentInfo, PathObservation, PeInspection, Probe, SignatureInspection,
    SignatureState, SystemProbe, clear_scan_caches, hidden_exclusion_reason,
    is_microsoft_publisher_name, normalize_watch_names, normalized_signer_name,
};
use crate::rules;
use crate::util::{
    contains_path, expand_percent_env, is_direct_child_of, normalized_for_compare, now_unix,
};
use crate::watchlist::{is_builtin_watch, merged_watch_names};

/// Build a report from already collected items. This entry point is public so
/// fixtures and embedders can exercise the same analysis pipeline without
/// touching the host's startup configuration.
pub fn scan_with(
    collection: Collection,
    env: &EnvironmentInfo,
    probe: &dyn Probe,
    watch_dlls: &[String],
    platform: &str,
    generated_at_unix: u64,
) -> ScanReport {
    clear_scan_caches();
    let user_watch = normalize_watch_names(watch_dlls);
    let watch = merged_watch_names(&user_watch);
    let mut report = ScanReport::empty(platform, generated_at_unix);
    report.coverage = collection.coverage;
    for (index, mut item) in collection.entries.into_iter().enumerate() {
        item.entry.id = format!("E{:04}", index + 1);
        for observation in item.facts {
            let entry_id = Some(item.entry.id.clone());
            push_entry_fact(&mut report, entry_id, observation);
        }
        report.entries.push(item.entry);
    }
    // Entries often share targets such as svchost.exe, and PE candidate checks
    // can revisit the same DLL. Memoize probe results for this scan only.
    let cached_probe = CachingProbe::new(probe);
    // Collectors may invoke the built-in collection twice in tests; the first
    // pass only assigns IDs and stores observations.
    let entries = report.entries.clone();
    for entry in &entries {
        analyze_entry(&mut report, entry, env, &cached_probe, &watch, &user_watch);
    }
    report.findings = rules::evaluate(&report);
    report.refresh_summary();
    report
}

struct CachingProbe<'a> {
    inner: &'a dyn Probe,
    observations: Mutex<HashMap<String, PathObservation>>,
    pe_inspections: Mutex<HashMap<String, PeInspection>>,
    signatures: Mutex<HashMap<String, SignatureInspection>>,
}

impl<'a> CachingProbe<'a> {
    fn new(inner: &'a dyn Probe) -> Self {
        Self {
            inner,
            observations: Mutex::new(HashMap::new()),
            pe_inspections: Mutex::new(HashMap::new()),
            signatures: Mutex::new(HashMap::new()),
        }
    }

    fn key(path: &Path) -> String {
        normalized_for_compare(path)
    }
}

impl Probe for CachingProbe<'_> {
    fn observe_path(&self, path: &Path, env: &EnvironmentInfo) -> PathObservation {
        let key = Self::key(path);
        if let Some(observation) = self
            .observations
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&key)
            .cloned()
        {
            return observation;
        }
        let observation = self.inner.observe_path(path, env);
        self.observations
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(key, observation.clone());
        observation
    }

    fn inspect_pe(&self, path: &Path, watch: &[String]) -> PeInspection {
        let key = Self::key(path);
        if let Some(inspection) = self
            .pe_inspections
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&key)
            .cloned()
        {
            return inspection;
        }
        let inspection = self.inner.inspect_pe(path, watch);
        self.pe_inspections
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(key, inspection.clone());
        inspection
    }

    fn signature(&self, path: &Path) -> SignatureState {
        self.signature_inspection(path).state
    }

    fn signature_inspection(&self, path: &Path) -> SignatureInspection {
        let key = Self::key(path);
        if let Some(signature) = self
            .signatures
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&key)
            .cloned()
        {
            return signature;
        }
        let signature = self.inner.signature_inspection(path);
        self.signatures
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(key, signature.clone());
        signature
    }
}

fn push_entry_fact(
    report: &mut ScanReport,
    entry_id: Option<String>,
    observation: EntryFact,
) -> String {
    let id = format!("F{:04}", report.facts.len() + 1);
    report.facts.push(Fact {
        id: id.clone(),
        entry_id,
        kind: observation.kind,
        summary: observation.summary,
        evidence: observation.evidence,
        data: observation.data,
    });
    id
}

#[allow(clippy::too_many_arguments)]
fn add_fact(
    report: &mut ScanReport,
    entry: &StartupEntry,
    kind: &str,
    summary: impl Into<String>,
    evidence: impl Into<String>,
    data: serde_json::Value,
) -> String {
    push_entry_fact(
        report,
        Some(entry.id.clone()),
        EntryFact::new(kind, summary, evidence).with_data(data),
    )
}

fn analyze_entry(
    report: &mut ScanReport,
    entry: &StartupEntry,
    env: &EnvironmentInfo,
    probe: &dyn Probe,
    watch: &[String],
    user_watch: &[String],
) {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut targets = entry.launch.targets.clone();
    if let Some(executable) = &entry.launch.executable
        && !targets
            .iter()
            .any(|target| target.role == TargetRole::Executable)
    {
        targets.push(crate::model::LaunchTarget {
            path: executable.clone(),
            role: TargetRole::Executable,
            reason: "启动命令".into(),
        });
    }
    for target in targets {
        let expanded = expand_percent_env(&target.path, &env.env);
        let key = if cfg!(windows) {
            format!("{}|{}", expanded.to_ascii_lowercase(), target.role.label())
        } else {
            format!("{}|{}", expanded, target.role.label())
        };
        if !seen.insert(key) {
            continue;
        }
        let path = Path::new(&expanded);
        let observation = probe.observe_path(path, env);
        let path_data = json!({
            "path": expanded,
            "canonical": observation.canonical.as_ref().map(|p| p.to_string_lossy().to_string()),
            "role": target.role,
            "reason": target.reason,
        });
        let evidence = format!("{}；对象由「{}」得到", entry.origin, target.reason);

        if observation.exists {
            let mut summary = format!("{} 存在", expanded);
            if observation.is_dir {
                summary.push_str("（是目录）");
            }
            if let Some(canonical) = &observation.canonical {
                let canonical_text = canonical.to_string_lossy();
                if canonical_text != expanded {
                    summary.push_str(&format!("；链接最终指向 {canonical_text}"));
                }
            }
            add_fact(
                report,
                entry,
                "path.exists",
                summary,
                &evidence,
                path_data.clone(),
            );
        } else if observation.denied_reason.is_none() && observation.error.is_none() {
            add_fact(
                report,
                entry,
                "path.missing",
                format!("{expanded} 当前不存在"),
                &evidence,
                path_data.clone(),
            );
        }
        if let Some(reason) = &observation.denied_reason {
            add_fact(
                report,
                entry,
                "path.denied",
                format!("{expanded}：{reason}"),
                &evidence,
                path_data.clone(),
            );
        }
        if let Some(error) = &observation.error {
            add_fact(
                report,
                entry,
                "path.error",
                format!("{expanded}：{error}"),
                &evidence,
                path_data.clone(),
            );
        }
        if !observation.hidden_reasons.is_empty() {
            if let Some(exclusion) = hidden_exclusion_reason(path, &observation, env) {
                add_fact(
                    report,
                    entry,
                    "path.hidden_excluded",
                    format!(
                        "{} 带隐藏属性，但位于隐藏文件排除范围（{}），不作为隐藏线索",
                        expanded, exclusion
                    ),
                    &evidence,
                    json!({
                        "path": expanded,
                        "role": target.role,
                        "reasons": observation.hidden_reasons,
                        "exclusion": exclusion,
                    }),
                );
            } else {
                add_fact(
                    report,
                    entry,
                    "path.hidden",
                    format!("{}：{}", expanded, observation.hidden_reasons.join("；")),
                    &evidence,
                    json!({
                        "path": expanded,
                        "role": target.role,
                        "reasons": observation.hidden_reasons,
                    }),
                );
            }
        }
        if let Some(root) = &observation.temp_root {
            add_fact(
                report,
                entry,
                "path.temp",
                format!(
                    "{expanded} 位于临时目录 {}（最终路径 {}）",
                    root.display(),
                    observation
                        .canonical
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| expanded.clone())
                ),
                &evidence,
                json!({
                    "path": expanded,
                    "root": root.to_string_lossy(),
                    "role": target.role,
                }),
            );
        }
        let target_key = normalized_for_compare(path);
        let listed_as_executable = entry.launch.targets.iter().any(|original| {
            original.role == TargetRole::Executable
                && normalized_for_compare(Path::new(&expand_percent_env(&original.path, &env.env)))
                    == target_key
        });
        let listed_only_as_non_executable = !listed_as_executable
            && entry.launch.targets.iter().any(|original| {
                original.role != TargetRole::Executable
                    && normalized_for_compare(Path::new(&expand_percent_env(
                        &original.path,
                        &env.env,
                    ))) == target_key
            });
        let windows_root_executable = target.role == TargetRole::Executable
            && !listed_only_as_non_executable
            && observation.exists
            && !observation.is_dir
            && env.windows_dir.as_deref().is_some_and(|root| {
                is_direct_child_of(path, root)
                    || observation
                        .canonical
                        .as_deref()
                        .is_some_and(|canonical| is_direct_child_of(canonical, root))
            });
        if observation.parent_writable == Some(true) && observation.exists {
            add_fact(
                report,
                entry,
                "path.parent_writable",
                format!("{expanded} 所在目录可由当前用户写入"),
                &evidence,
                json!({
                    "path": expanded,
                    "role": target.role,
                }),
            );
        }

        if observation.exists
            && !observation.is_dir
            && matches!(target.role, TargetRole::Executable | TargetRole::Module)
        {
            match probe.inspect_pe(path, watch) {
                PeInspection::NotPe => {
                    if windows_root_executable {
                        add_windows_root_fact(report, entry, &expanded, &evidence, &path_data);
                    }
                }
                PeInspection::Error(message) => {
                    add_fact(
                        report,
                        entry,
                        "pe.unreadable",
                        format!("无法读取 {expanded} 的 PE 结构：{message}"),
                        &evidence,
                        path_data.clone(),
                    );
                    if windows_root_executable {
                        add_windows_root_fact(report, entry, &expanded, &evidence, &path_data);
                    }
                }
                PeInspection::Parsed(pe) => {
                    let signature = probe.signature_inspection(path);
                    let microsoft_install_location = is_microsoft_install_location(path, env);
                    add_fact(
                        report,
                        entry,
                        "pe.signature",
                        format!("{expanded}：{}", signature.state.label()),
                        &evidence,
                        json!({
                            "path": expanded,
                            "role": target.role,
                            "signature": signature.state,
                            "signer": signature.signer,
                            "signer_cert_sha256": signature.signer_cert_sha256,
                            "microsoft_install_location": microsoft_install_location,
                        }),
                    );
                    if windows_root_executable && !is_microsoft_windows_binary(&signature) {
                        add_windows_root_fact(report, entry, &expanded, &evidence, &path_data);
                    }
                    if target.role == TargetRole::Executable {
                        let names = pe.imports.all_unique();
                        if !names.is_empty() {
                            add_fact(
                                report,
                                entry,
                                "pe.imports",
                                format!(
                                    "{expanded} 的导入表请求 {} 个不同 DLL（含延迟导入）",
                                    names.len()
                                ),
                                &evidence,
                                json!({
                                    "path": expanded,
                                    "imports": names,
                                    "regular": pe.imports.imports,
                                    "delay": pe.imports.delay_imports,
                                }),
                            );
                        }
                    }
                    for candidate in pe.candidates {
                        // DLLs sitting beside executables in the protected
                        // Windows directory are the normal system layout.
                        // Import-name matching there is not a useful lead
                        // unless the user explicitly put the name on the
                        // watch list.
                        let builtin_watched =
                            candidate.watched && is_builtin_watch(&candidate.name);
                        let user_watched = user_watch.iter().any(|name| name == &candidate.name)
                            || (candidate.watched && !is_builtin_watch(&candidate.name));
                        if observation.in_windows_dir && !user_watched {
                            continue;
                        }
                        // A valid DLL with the same signer identity as its
                        // startup target is part of that software's own signed
                        // payload. Do not list it as a same-directory candidate.
                        // Missing signer identity never suppresses a candidate.
                        if same_valid_signer(&signature, &candidate)
                            || is_microsoft_vc_runtime_baseline(&candidate)
                        {
                            continue;
                        }
                        let flags = match (candidate.imported, candidate.watched) {
                            (true, true) if builtin_watched => "导入同名且命中内置关注名单",
                            (true, true) => "导入同名且命中自定义关注名单",
                            (true, false) => "与导入同名",
                            (false, true) if builtin_watched => "命中内置关注名单",
                            (false, true) => "命中自定义关注名单",
                            (false, false) => "同目录候选",
                        };
                        add_fact(
                            report,
                            entry,
                            "dll.sibling",
                            format!(
                                "{}：{}（{}，{}）",
                                candidate.path,
                                candidate.name,
                                flags,
                                candidate.signature.label()
                            ),
                            format!("{}；与 {} 同目录", entry.origin, expanded),
                            json!({
                                "name": candidate.name,
                                "path": candidate.path,
                                "signature": candidate.signature,
                                "signer": candidate.signer,
                                "signer_cert_sha256": candidate.signer_cert_sha256,
                                "imported": candidate.imported,
                                "watched": candidate.watched,
                                "builtin_watch": builtin_watched,
                                "user_watch": user_watched,
                            }),
                        );
                    }
                }
            }
        }
    }
}

fn same_valid_signer(target: &SignatureInspection, candidate: &DllCandidate) -> bool {
    if target.state != SignatureState::Valid || candidate.signature != SignatureState::Valid {
        return false;
    }
    let same_certificate = matches!(
        (&target.signer_cert_sha256, &candidate.signer_cert_sha256),
        (Some(left), Some(right)) if left.eq_ignore_ascii_case(right)
    );
    let same_publisher = matches!(
        (&target.signer, &candidate.signer),
        (Some(left), Some(right)) if normalized_signer_name(left) == normalized_signer_name(right)
    );
    same_certificate || same_publisher
}

fn is_microsoft_windows_binary(signature: &SignatureInspection) -> bool {
    signature.state == SignatureState::Valid
        && signature
            .signer
            .as_deref()
            .is_some_and(is_microsoft_publisher_name)
}

fn is_microsoft_install_location(path: &Path, env: &EnvironmentInfo) -> bool {
    if env
        .windows_dir
        .as_deref()
        .is_some_and(|root| contains_path(path, root))
    {
        return true;
    }
    let normalized_path = normalized_for_compare(path).to_ascii_lowercase();
    for key in [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
    ] {
        let Some(root) = env
            .env
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(key))
            .map(|(_, value)| value)
        else {
            continue;
        };
        let root = normalized_for_compare(Path::new(root)).to_ascii_lowercase();
        let root = root.trim_end_matches('/');
        let prefix = format!("{root}/");
        if let Some(relative) = normalized_path.strip_prefix(&prefix)
            && relative
                .split('/')
                .any(|component| component.starts_with("microsoft"))
        {
            return true;
        }
    }
    false
}

fn is_microsoft_vc_runtime_baseline(candidate: &DllCandidate) -> bool {
    candidate.signature == SignatureState::Valid
        && candidate
            .signer
            .as_deref()
            .is_some_and(is_microsoft_publisher_name)
        && is_microsoft_vc_runtime_dll(&candidate.name)
}

fn is_microsoft_vc_runtime_dll(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    if !name.ends_with(".dll") {
        return false;
    }
    if name.starts_with("api-ms-win-crt-") {
        return true;
    }
    if matches!(name.as_str(), "ucrtbase.dll" | "msvcp_win.dll") {
        return true;
    }
    ["vcruntime", "msvcp", "msvcr", "concrt", "vcomp", "vccorlib"]
        .iter()
        .any(|prefix| {
            name.strip_prefix(prefix)
                .and_then(|rest| rest.chars().next())
                .is_some_and(|first| first.is_ascii_digit())
        })
}

fn add_windows_root_fact(
    report: &mut ScanReport,
    entry: &StartupEntry,
    expanded: &str,
    evidence: &str,
    path_data: &serde_json::Value,
) {
    add_fact(
        report,
        entry,
        "path.windows_dir",
        format!(
            "{expanded} 是直接位于 Windows 根目录的非 Microsoft 系统签名可执行程序（不含子目录）"
        ),
        evidence,
        path_data.clone(),
    );
}

/// Run a read-only scan of the current machine.
pub fn scan(options: &ScanOptions) -> ScanReport {
    let generated_at_unix = now_unix();
    let collection = collect_current(options);
    let mut env = EnvironmentInfo::current();
    env.hidden_exclusions
        .extend(options.excluded_hidden_paths.iter().cloned());
    scan_with(
        collection,
        &env,
        &SystemProbe,
        &options.watch_dlls,
        std::env::consts::OS,
        generated_at_unix,
    )
}
