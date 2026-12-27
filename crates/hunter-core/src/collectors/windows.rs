use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine as _;
use encoding_rs::{Encoding, UTF_16BE, UTF_16LE};
use roxmltree::{Document, Node};
use winreg::RegKey;
use winreg::enums::{
    HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY,
    KEY_WOW64_64KEY,
};

use crate::collectors::command::{
    has_encoded_powershell, is_script_host, make_launch, make_launch_from_line,
};
use crate::model::{
    CollectedEntry, Collection, Coverage, CoverageStatus, EntryFact, LaunchSpec, Scope, SourceKind,
    StartupEntry, TargetRole,
};
use crate::util::{expand_percent_env, sanitize_text, split_command_line};

#[derive(Debug, Clone)]
pub struct WindowsRoots {
    pub windows_dir: Option<PathBuf>,
    pub appdata: Option<PathBuf>,
    pub program_data: Option<PathBuf>,
    pub env: Vec<(String, String)>,
}

impl WindowsRoots {
    pub fn actual() -> Self {
        Self {
            windows_dir: std::env::var_os("SystemRoot").map(PathBuf::from),
            appdata: std::env::var_os("APPDATA").map(PathBuf::from),
            program_data: std::env::var_os("ProgramData").map(PathBuf::from),
            env: std::env::vars().collect(),
        }
    }
}

pub fn collect_windows() -> Collection {
    collect_windows_roots(&WindowsRoots::actual())
}

/// Windows collectors are split so registry access and file-backed task tests
/// can be exercised independently on a native Windows builder.
pub fn collect_windows_roots(roots: &WindowsRoots) -> Collection {
    let mut collection = Collection::default();
    collection.extend(collect_registry_run());
    collection.extend(collect_winlogon(roots));
    collection.extend(collect_startup_folders(roots));
    collection.extend(collect_services(roots));
    collection.extend(collect_tasks(roots));
    collection
}

fn cov(source: &str, checked: usize, errors: &[String], note: &str, important: bool) -> Coverage {
    if errors.is_empty() {
        Coverage {
            source: source.into(),
            important,
            status: CoverageStatus::Complete,
            checked,
            note: note.into(),
        }
    } else {
        Coverage {
            source: source.into(),
            important,
            status: CoverageStatus::Partial,
            checked,
            note: format!(
                "{}；{}",
                errors
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("；"),
                note
            ),
        }
    }
}

fn expand_windows_path(input: &str, env: &[(String, String)]) -> String {
    let expanded = expand_percent_env(input, env);
    let system_root = env
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("SystemRoot"))
        .map(|(_, value)| value.clone())
        .unwrap_or_else(|| r"C:\Windows".into());
    if expanded.len() >= 12 && expanded[..12].eq_ignore_ascii_case(r"\SystemRoot\") {
        return format!(
            "{}\\{}",
            system_root.trim_end_matches('\\'),
            &expanded[12..]
        );
    }
    if let Some(rest) = expanded.strip_prefix(r"\??\") {
        return rest.to_string();
    }
    if expanded.len() >= 8 && expanded[..8].eq_ignore_ascii_case("System32") {
        return format!("{}\\{}", system_root.trim_end_matches('\\'), expanded);
    }
    expanded
}

fn error_is_missing(error: &std::io::Error) -> bool {
    error.kind() == ErrorKind::NotFound || error.raw_os_error() == Some(2)
}

fn collect_registry_run() -> Collection {
    let mut collection = Collection::default();
    let mut errors = Vec::new();
    let mut checked = 0usize;
    let locations = [
        (
            HKEY_CURRENT_USER,
            "HKCU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            Scope::User,
            false,
        ),
        (
            HKEY_CURRENT_USER,
            "HKCU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            Scope::User,
            true,
        ),
        (
            HKEY_CURRENT_USER,
            "HKCU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            Scope::User,
            false,
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            Scope::System,
            false,
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            Scope::System,
            true,
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            Scope::System,
            false,
        ),
    ];
    let env: Vec<(String, String)> = std::env::vars().collect();
    for (hive, hive_label, subkey, scope, run_once) in locations {
        for (view_label, view_flag) in [("64", KEY_WOW64_64KEY), ("32", KEY_WOW64_32KEY)] {
            let root = RegKey::predef(hive);
            let key = match root.open_subkey_with_flags(subkey, KEY_READ | view_flag) {
                Ok(key) => key,
                Err(error) if error_is_missing(&error) => continue,
                Err(error) => {
                    errors.push(format!(
                        "{hive_label}\\{subkey}（{view_label} 位）：{error}"
                    ));
                    continue;
                }
            };
            for value_name in key
                .enum_values()
                .filter_map(Result::ok)
                .map(|(name, _)| name)
            {
                let value = match key.get_value::<String, _>(&value_name) {
                    Ok(value) => value,
                    Err(error) => {
                        errors.push(format!("{hive_label}\\{subkey}\\{value_name}：{error}"));
                        continue;
                    }
                };
                let command = expand_windows_path(&value, &env);
                if command.trim().is_empty() {
                    continue;
                }
                checked += 1;
                let mut metadata = BTreeMap::new();
                metadata.insert("registry.key".into(), format!("{hive_label}\\{subkey}"));
                metadata.insert("registry.value".into(), sanitize_text(&value_name));
                metadata.insert("registry.view".into(), view_label.into());
                collection.entries.push(CollectedEntry::new(StartupEntry {
                    id: String::new(),
                    source: SourceKind::RegistryRun,
                    scope,
                    name: sanitize_text(&value_name),
                    description: if run_once {
                        "RunOnce 注册表值".into()
                    } else {
                        "Run 注册表值".into()
                    },
                    origin: registry_run_origin(hive_label, subkey, &value_name),
                    enabled: true,
                    launch: make_launch_from_line(&command, None),
                    metadata,
                }));
            }
        }
    }
    collection.entries = merge_identical_registry_view_entries(collection.entries);
    collection.coverage.push(cov(
        "registry-run",
        checked,
        &errors,
        "HKLM/HKCU Run、RunOnce、策略 Run 的 32/64 位视图",
        true,
    ));
    collection
}

fn registry_run_origin(hive_label: &str, subkey: &str, value_name: &str) -> String {
    format!("{hive_label}\\{subkey}\\{value_name}")
}

fn merge_identical_registry_view_entries(entries: Vec<CollectedEntry>) -> Vec<CollectedEntry> {
    let mut merged: Vec<CollectedEntry> = Vec::with_capacity(entries.len());
    let mut seen: BTreeMap<(String, String), usize> = BTreeMap::new();
    for collected in entries {
        let view = collected
            .entry
            .metadata
            .get("registry.view")
            .cloned()
            .unwrap_or_default();
        let key = (
            collected.entry.origin.clone(),
            collected.entry.launch.command_line.clone(),
        );
        if let Some(&index) = seen.get(&key) {
            let existing = merged[index]
                .entry
                .metadata
                .entry("registry.view".into())
                .or_default();
            if !view.is_empty() && !existing.split(',').any(|part| part == view) {
                if !existing.is_empty() {
                    existing.push(',');
                }
                existing.push_str(&view);
            }
            continue;
        }
        seen.insert(key, merged.len());
        merged.push(collected);
    }
    merged
}

fn registry_string(key: &RegKey, name: &str) -> Option<String> {
    key.get_value::<String, _>(name).ok()
}

fn resolve_bare(name: &str, directory: &Path) -> String {
    if name.contains('\\') || name.contains('/') || Path::new(name).is_absolute() {
        name.to_string()
    } else {
        directory.join(name).to_string_lossy().to_string()
    }
}

fn collect_winlogon(roots: &WindowsRoots) -> Collection {
    let mut collection = Collection::default();
    let mut errors = Vec::new();
    let mut checked = 0usize;
    let subkey = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let key = match RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(subkey, KEY_READ | KEY_WOW64_64KEY)
    {
        Ok(key) => key,
        Err(error) if error_is_missing(&error) => {
            collection
                .coverage
                .push(cov("winlogon", 0, &[], "未找到 Winlogon 注册表键", true));
            return collection;
        }
        Err(error) => {
            errors.push(error.to_string());
            collection
                .coverage
                .push(cov("winlogon", 0, &errors, "无法读取 Winlogon", true));
            return collection;
        }
    };
    let windows_dir = roots
        .windows_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let system32 = windows_dir.join("System32");
    for value_name in ["Shell", "Userinit", "Taskman"] {
        let Some(raw) = registry_string(&key, value_name) else {
            continue;
        };
        for segment in raw
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
        {
            let command = resolve_bare(
                segment,
                if value_name == "Shell" {
                    &windows_dir
                } else {
                    &system32
                },
            );
            checked += 1;
            let mut metadata = BTreeMap::new();
            metadata.insert("registry.key".into(), format!("HKLM\\{subkey}"));
            metadata.insert("registry.value".into(), value_name.into());
            collection.entries.push(CollectedEntry::new(StartupEntry {
                id: String::new(),
                source: SourceKind::Winlogon,
                scope: Scope::System,
                name: format!("Winlogon\\{value_name}"),
                description: "Winlogon 启动/登录配置".into(),
                origin: format!("HKLM\\{subkey}\\{value_name}"),
                enabled: true,
                launch: make_launch_from_line(&command, None),
                metadata,
            }));
        }
    }
    collection.coverage.push(cov(
        "winlogon",
        checked,
        &errors,
        "Shell、Userinit、Taskman 值；不包含 Notify 包",
        true,
    ));
    collection
}

fn collect_startup_folders(roots: &WindowsRoots) -> Collection {
    let mut collection = Collection::default();
    let mut errors = Vec::new();
    let mut checked = 0usize;
    let mut candidates: Vec<(PathBuf, Scope)> = Vec::new();
    if let Some(appdata) = &roots.appdata {
        candidates.push((
            appdata.join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
            Scope::User,
        ));
    }
    if let Some(program_data) = &roots.program_data {
        candidates.push((
            program_data.join(r"Microsoft\Windows\Start Menu\Programs\StartUp"),
            Scope::System,
        ));
        // The final directory casing differs across Windows versions. Check
        // the common spelling if the upper-case variant does not exist.
        let alt = program_data.join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        if alt
            != candidates
                .last()
                .map(|(path, _)| path.clone())
                .unwrap_or_default()
            && alt.exists()
        {
            candidates.push((alt, Scope::System));
        }
    }
    let mut seen_paths = BTreeSet::new();
    for (directory, scope) in candidates {
        let read = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error_is_missing(&error) => continue,
            Err(error) => {
                errors.push(format!("{}：{error}", directory.display()));
                continue;
            }
        };
        for entry in read.flatten() {
            let path = entry.path();
            if !path.is_file() || !seen_paths.insert(path.clone()) {
                continue;
            }
            let filename = entry.file_name().to_string_lossy().to_string();
            if filename.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            checked += 1;
            let mut metadata = BTreeMap::new();
            metadata.insert("startup.file".into(), path.to_string_lossy().to_string());
            let mut facts = Vec::new();
            let is_lnk = filename.to_ascii_lowercase().ends_with(".lnk");
            let launch = if is_lnk {
                match lnk::ShellLink::open(&path, lnk::encoding::WINDOWS_1252) {
                    Ok(link) => match link.link_target() {
                        Some(target) if !target.trim().is_empty() => {
                            metadata.insert("shortcut.target".into(), sanitize_text(&target));
                            make_launch(
                                &target,
                                "",
                                None,
                                Some(&format!("{} -> {}", path.display(), target)),
                            )
                        }
                        _ => {
                            facts.push(EntryFact::new(
                                "shortcut.unresolved",
                                format!("{filename} 没有可解析的文件系统目标"),
                                path.to_string_lossy().to_string(),
                            ));
                            LaunchSpec {
                                command_line: path.to_string_lossy().to_string(),
                                ..LaunchSpec::default()
                            }
                        }
                    },
                    Err(error) => {
                        facts.push(EntryFact::new(
                            "shortcut.unresolved",
                            format!("无法解析快捷方式 {filename}：{error}"),
                            path.to_string_lossy().to_string(),
                        ));
                        LaunchSpec {
                            command_line: path.to_string_lossy().to_string(),
                            ..LaunchSpec::default()
                        }
                    }
                }
            } else if filename.to_ascii_lowercase().ends_with(".url") {
                facts.push(EntryFact::new(
                    "shortcut.internet_url",
                    format!("{filename} 是 Internet 快捷方式，未自动打开其目标"),
                    path.to_string_lossy().to_string(),
                ));
                LaunchSpec {
                    command_line: path.to_string_lossy().to_string(),
                    ..LaunchSpec::default()
                }
            } else {
                make_launch(&path.to_string_lossy(), "", None, None)
            };
            let mut item = CollectedEntry::new(StartupEntry {
                id: String::new(),
                source: SourceKind::StartupFolder,
                scope,
                name: sanitize_text(&filename),
                description: "启动文件夹中的文件".into(),
                origin: path.to_string_lossy().to_string(),
                enabled: true,
                launch,
                metadata,
            });
            item.facts = facts;
            collection.entries.push(item);
        }
    }
    collection.coverage.push(cov(
        "startup-folder",
        checked,
        &errors,
        "当前用户和公共启动文件夹",
        true,
    ));
    collection
}

fn collect_services(roots: &WindowsRoots) -> Collection {
    let mut collection = Collection::default();
    let mut errors = Vec::new();
    let mut checked = 0usize;
    let services_root = r"SYSTEM\CurrentControlSet\Services";
    let key = match RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(services_root, KEY_READ | KEY_WOW64_64KEY)
    {
        Ok(key) => key,
        Err(error) if error_is_missing(&error) => {
            collection
                .coverage
                .push(cov("services", 0, &[], "未找到 Services 注册表键", true));
            return collection;
        }
        Err(error) => {
            errors.push(error.to_string());
            collection
                .coverage
                .push(cov("services", 0, &errors, "无法枚举服务", true));
            return collection;
        }
    };
    for service_name in key.enum_keys().filter_map(Result::ok) {
        let Some(service) = key.open_subkey_with_flags(&service_name, KEY_READ).ok() else {
            continue;
        };
        let start = service.get_value::<u32, _>("Start").unwrap_or(3);
        let service_type = service.get_value::<u32, _>("Type").unwrap_or(0);
        let is_win32 = service_type & (0x10 | 0x20 | 0x40) != 0;
        if start != 2 || !is_win32 {
            continue;
        }
        let raw_image = match registry_string(&service, "ImagePath") {
            Some(value) if !value.trim().is_empty() => value,
            _ => {
                errors.push(format!("服务 {service_name} 缺少 ImagePath"));
                continue;
            }
        };
        let image = expand_windows_path(&raw_image, &roots.env);
        let raw_display = registry_string(&service, "DisplayName");
        // MUI resources such as `@%SystemRoot%\System32\foo.dll,-101` are
        // localization references, not useful display names. The service key
        // is stable and unambiguous when the resource is not resolved here.
        let display = raw_display
            .as_ref()
            .filter(|value| !value.trim_start().starts_with('@') && !value.contains('%'))
            .cloned()
            .unwrap_or_else(|| service_name.clone());
        let delayed = service
            .get_value::<u32, _>("DelayedAutostart")
            .map(|value| value != 0)
            .unwrap_or(false);
        let mut launch = make_launch_from_line(&image, None);
        if let Ok(parameters) = service.open_subkey_with_flags("Parameters", KEY_READ)
            && let Some(service_dll) = registry_string(&parameters, "ServiceDll")
        {
            let dll = expand_windows_path(&service_dll, &roots.env);
            launch.add_target(dll, TargetRole::Module, "Parameters\\ServiceDll");
        }
        checked += 1;
        let mut metadata = BTreeMap::new();
        metadata.insert("service.name".into(), sanitize_text(&service_name));
        if let Some(raw_display) = raw_display {
            metadata.insert(
                "service.display_name_raw".into(),
                sanitize_text(&raw_display),
            );
        }
        metadata.insert("service.display_name".into(), sanitize_text(&display));
        metadata.insert("service.delayed_autostart".into(), delayed.to_string());
        metadata.insert("service.image_path".into(), sanitize_text(&image));
        collection.entries.push(CollectedEntry::new(StartupEntry {
            id: String::new(),
            source: SourceKind::Service,
            scope: Scope::System,
            name: sanitize_text(&display),
            description: "自动启动的 Win32 服务".into(),
            origin: format!("HKLM\\{services_root}\\{service_name}"),
            enabled: true,
            launch,
            metadata,
        }));
    }
    collection.coverage.push(cov(
        "services",
        checked,
        &errors,
        "Start=2 的 Win32 服务；不包含内核驱动和按需启动服务",
        true,
    ));
    collection
}

fn collect_tasks(roots: &WindowsRoots) -> Collection {
    let mut collection = Collection::default();
    let Some(windows_dir) = &roots.windows_dir else {
        collection.coverage.push(Coverage {
            source: "scheduled-tasks".into(),
            important: true,
            status: CoverageStatus::Unavailable,
            checked: 0,
            note: "无法确定 Windows 目录，不能枚举 System32\\Tasks".into(),
        });
        return collection;
    };
    let tasks_dir = windows_dir.join(r"System32\Tasks");
    let mut errors = Vec::new();
    let mut checked = 0usize;
    let mut files = Vec::new();
    walk_tasks(&tasks_dir, &PathBuf::new(), 0, &mut files, &mut errors);
    files.sort_by(|left, right| left.1.cmp(&right.1));
    let had_file_errors = !errors.is_empty();
    let mut existing_names: BTreeSet<String> = BTreeSet::new();
    for (path, relative) in files {
        checked += 1;
        let bytes = match fs::read(&path) {
            Ok(value) => value,
            Err(error) => {
                errors.push(format!("{}：{error}", path.display()));
                continue;
            }
        };
        let text = match decode_task_xml_bytes(&bytes) {
            Ok(value) => value,
            Err(error) => {
                errors.push(format!("{}：{error}", path.display()));
                continue;
            }
        };
        match parse_task_xml(&text, &path, &relative, &roots.env) {
            Ok(Some(mut item)) => {
                item.entry
                    .metadata
                    .insert("task.source".into(), "tasks_directory".into());
                item.entry.metadata.insert(
                    "task.source_relative".into(),
                    sanitize_text(&normalize_task_name(&relative)),
                );
                attach_com_handler_components(&mut item, roots);
                existing_names.insert(item.entry.name.to_ascii_lowercase());
                collection.entries.push(item);
            }
            Ok(None) => {} // disabled
            Err(error) => errors.push(format!("{}：{error}", path.display())),
        }
    }
    // Modern Windows ACLs often deny ordinary users direct listing of
    // System32\Tasks. The Task Scheduler service can still export the tasks
    // visible to that user. The fallback invokes only the trusted system
    // utility with fixed arguments; task definitions themselves are never run.
    let fallback_needed = had_file_errors || existing_names.is_empty();
    let mut fallback_note = "";
    if fallback_needed {
        let fallback_result = collect_tasks_via_schtasks(roots);
        match fallback_result {
            Ok((items, extra_errors, fallback_checked)) => {
                checked += fallback_checked;
                for item in items {
                    if existing_names.insert(item.entry.name.to_ascii_lowercase()) {
                        collection.entries.push(item);
                    }
                }
                errors.extend(extra_errors);
                fallback_note = "；任务目录受限时回退到 schtasks 导出当前用户可见任务，仍可能有当前权限不可见的任务";
            }
            Err(error) => errors.push(format!("schtasks 回退枚举失败：{error}")),
        }
    }
    collection.coverage.push(cov(
        "scheduled-tasks",
        checked,
        &errors,
        &format!(
            "System32\\Tasks 中的可读任务定义及权限允许的任务计划程序导出；已禁用任务不计为启动项{fallback_note}"
        ),
        true,
    ));
    collection
}

fn decode_task_xml_bytes(bytes: &[u8]) -> Result<String, String> {
    if let Some((encoding, bom_length)) = Encoding::for_bom(bytes) {
        return decode_task_xml_as(encoding, &bytes[bom_length..]);
    }
    if let Some(encoding) = sniff_bomless_utf16(bytes) {
        return decode_task_xml_as(encoding, bytes);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        return Ok(text.to_string());
    }
    if let Some(encoding) = declared_xml_encoding(bytes) {
        return decode_task_xml_as(encoding, bytes);
    }
    Err("任务 XML 既不是有效 UTF-8，也没有 BOM 或可识别的 encoding 声明，无法确定编码".into())
}

fn decode_task_xml_as(encoding: &'static Encoding, bytes: &[u8]) -> Result<String, String> {
    encoding
        .decode_without_bom_handling_and_without_replacement(bytes)
        .map(|text| text.into_owned())
        .ok_or_else(|| {
            format!(
                "任务 XML 声明或标记为 {} 编码，但包含无法解码的字节",
                encoding.name()
            )
        })
}

fn sniff_bomless_utf16(bytes: &[u8]) -> Option<&'static Encoding> {
    if bytes.len() < 4 || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let sample_length = bytes.len().min(64);
    let sample = &bytes[..sample_length];
    let pairs = sample_length / 2;
    let zero_even = sample.iter().step_by(2).filter(|byte| **byte == 0).count();
    let zero_odd = sample
        .iter()
        .skip(1)
        .step_by(2)
        .filter(|byte| **byte == 0)
        .count();
    if zero_odd * 3 >= pairs * 2 && zero_odd > zero_even {
        Some(UTF_16LE)
    } else if zero_even * 3 >= pairs * 2 && zero_even > zero_odd {
        Some(UTF_16BE)
    } else {
        None
    }
}

fn declared_xml_encoding(bytes: &[u8]) -> Option<&'static Encoding> {
    if !bytes.starts_with(b"<?xml") {
        return None;
    }
    let declaration_end = bytes.windows(2).position(|pair| pair == b"?>")?;
    let declaration = std::str::from_utf8(&bytes[..declaration_end]).ok()?;
    let lower = declaration.to_ascii_lowercase();
    let encoding_start = lower.find("encoding")? + "encoding".len();
    let mut rest = declaration[encoding_start..].trim_start();
    rest = rest.strip_prefix('=')?.trim_start();
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let rest = &rest[quote.len_utf8()..];
    let label_end = rest.find(quote)?;
    Encoding::for_label(rest[..label_end].trim().as_bytes())
}

fn collect_tasks_via_schtasks(
    roots: &WindowsRoots,
) -> Result<(Vec<CollectedEntry>, Vec<String>, usize), String> {
    let executable = roots
        .windows_dir
        .as_ref()
        .map(|directory| directory.join(r"System32\schtasks.exe"))
        .filter(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from("schtasks.exe"));
    let mut command = Command::new(executable);
    command.args(["/Query", "/XML"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let output = command
        .output()
        .map_err(|error| format!("无法启动 schtasks.exe：{error}"))?;
    if !output.status.success() {
        return Err(format!(
            "schtasks.exe 返回 {}：{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
                .chars()
                .take(300)
                .collect::<String>()
        ));
    }
    let text = String::from_utf8(output.stdout)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned());
    let mut items = Vec::new();
    let mut errors = Vec::new();
    let mut checked = 0usize;
    // `/Query /XML` emits a wrapper containing one XML declaration and Task
    // root per task. Each fragment is parsed on its own.
    for fragment in text.split("<?xml").skip(1) {
        let Some(start) = fragment.find("<Task") else {
            continue;
        };
        let Some(end_marker) = fragment.rfind("</Task>") else {
            continue;
        };
        let end = end_marker + "</Task>".len();
        if start >= end {
            continue;
        }
        let xml = &fragment[start..end];
        checked += 1;
        match parse_task_xml(xml, Path::new("Task Scheduler"), "Task", &roots.env) {
            Ok(Some(mut item)) => {
                item.entry.origin = format!("Task Scheduler：{}", item.entry.name);
                item.entry
                    .metadata
                    .insert("task.source".into(), "schtasks".into());
                attach_com_handler_components(&mut item, roots);
                for fact in &mut item.facts {
                    fact.evidence = item.entry.origin.clone();
                }
                items.push(item);
            }
            Ok(None) => {}
            Err(error) => errors.push(format!("schtasks 导出的任务：{error}")),
        }
    }
    Ok((items, errors, checked))
}

fn normalize_task_name(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.starts_with('\\') {
        trimmed.to_string()
    } else {
        format!("\\{trimmed}")
    }
}

fn is_absolute_windows_path(path: &str) -> bool {
    let path = path.trim();
    let bytes = path.as_bytes();
    path.starts_with('\\')
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/'))
}

fn normalize_com_clsid(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
        .unwrap_or(trimmed);
    let parts: Vec<&str> = inner.split('-').collect();
    let expected_lengths = [8, 4, 4, 4, 12];
    if parts.len() != expected_lengths.len()
        || !parts.iter().zip(expected_lengths).all(|(part, length)| {
            part.len() == length && part.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    {
        return None;
    }
    Some(format!("{{{}}}", inner.to_ascii_uppercase()))
}

fn resolve_com_handler_server(class_id: &str, env: &[(String, String)]) -> Option<String> {
    let class_key = format!(r"CLSID\{class_id}");
    let root = RegKey::predef(HKEY_CLASSES_ROOT);
    for server_key in ["InprocServer32", "LocalServer32"] {
        for flags in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
            let Ok(key) =
                root.open_subkey_with_flags(format!(r"{class_key}\{server_key}"), KEY_READ | flags)
            else {
                continue;
            };
            let Ok(raw) = key.get_value::<String, _>("") else {
                continue;
            };
            if let Some(path) = registered_server_path(&raw, env) {
                return Some(path);
            }
        }
    }
    None
}

fn registered_server_path(raw: &str, env: &[(String, String)]) -> Option<String> {
    let expanded = expand_windows_path(raw, env);
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return None;
    }
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|rest| rest.split('"').next())
        .unwrap_or(trimmed);
    if Path::new(unquoted).is_file() {
        return Some(unquoted.to_string());
    }
    for token in split_command_line(trimmed) {
        let candidate = token.trim_matches('"');
        if Path::new(candidate).is_file() {
            return Some(candidate.to_string());
        }
    }
    None
}

fn attach_com_handler_components(item: &mut CollectedEntry, roots: &WindowsRoots) {
    let Some(class_ids) = item.entry.metadata.get("task.com_handler_ids").cloned() else {
        return;
    };
    if class_ids.is_empty() {
        return;
    }
    let mut resolved = 0usize;
    let mut servers = Vec::new();
    for (index, class_id) in class_ids
        .split(',')
        .filter(|class_id| !class_id.is_empty())
        .enumerate()
    {
        let Some(server) = resolve_com_handler_server(class_id, &roots.env) else {
            continue;
        };
        let lowercase = server.to_ascii_lowercase();
        let role = if lowercase.ends_with(".exe") || lowercase.ends_with(".com") {
            if item.entry.launch.executable.is_none() {
                item.entry.launch.executable = Some(server.clone());
            }
            TargetRole::Executable
        } else {
            TargetRole::Module
        };
        item.entry
            .launch
            .add_target(server.clone(), role, format!("COM Handler #{}", index + 1));
        resolved += 1;
        if !servers.contains(&server) {
            servers.push(server);
        }
    }
    item.entry
        .metadata
        .insert("task.com_handler_targets".into(), resolved.to_string());
    if !servers.is_empty() {
        item.entry.metadata.insert(
            "task.com_handler_servers".into(),
            sanitize_text(&servers.join(" ; ")),
        );
    }
}

fn walk_tasks(
    root: &Path,
    relative: &Path,
    depth: usize,
    files: &mut Vec<(PathBuf, String)>,
    errors: &mut Vec<String>,
) {
    if depth > 24 {
        errors.push(format!("任务目录 {} 超过最大深度", root.display()));
        return;
    }
    let entries = match fs::read_dir(root) {
        Ok(value) => value,
        Err(error) if error_is_missing(&error) => return,
        Err(error) => {
            errors.push(format!("{}：{error}", root.display()));
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(value) => value,
            Err(error) => {
                errors.push(format!("{}：{error}", path.display()));
                continue;
            }
        };
        if file_type.is_symlink() {
            continue;
        }
        let next_relative = relative.join(entry.file_name());
        if file_type.is_dir() {
            walk_tasks(&path, &next_relative, depth + 1, files, errors);
        } else if file_type.is_file() {
            let name = next_relative
                .components()
                .map(|part| part.as_os_str().to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join("\\");
            files.push((path, name));
        }
    }
}

fn element_children<'a, 'input>(
    node: Node<'a, 'input>,
    name: &'a str,
) -> impl Iterator<Item = Node<'a, 'input>> {
    node.children()
        .filter(move |child| child.is_element() && child.tag_name().name() == name)
}

fn child_text(node: Node<'_, '_>, name: &str) -> Option<String> {
    node.children()
        .find(|child| child.is_element() && child.tag_name().name() == name)
        .and_then(|child| child.text())
        .map(|text| sanitize_text(text.trim()))
        .filter(|text| !text.is_empty())
}

fn child_bool(node: Node<'_, '_>, name: &str) -> Option<bool> {
    child_text(node, name).map(|value| value.eq_ignore_ascii_case("true"))
}

fn parse_task_xml(
    text: &str,
    path: &Path,
    task_name: &str,
    env: &[(String, String)],
) -> Result<Option<CollectedEntry>, String> {
    let document = Document::parse(text).map_err(|error| format!("任务 XML 无效：{error}"))?;
    let root = document.root_element();
    let settings = root
        .children()
        .find(|child| child.is_element() && child.tag_name().name() == "Settings");
    if let Some(settings) = settings
        && (child_bool(settings, "Enabled") == Some(false)
            || child_text(settings, "Enabled").is_some_and(|value| value == "false"))
    {
        return Ok(None);
    }
    let hidden = settings
        .and_then(|node| child_bool(node, "Hidden"))
        .unwrap_or(false);
    let registration = root
        .children()
        .find(|child| child.is_element() && child.tag_name().name() == "RegistrationInfo");
    let author = registration
        .and_then(|node| child_text(node, "Author"))
        .unwrap_or_default();
    let date = registration
        .and_then(|node| child_text(node, "Date"))
        .unwrap_or_default();
    let description = registration
        .and_then(|node| child_text(node, "Description"))
        .unwrap_or_default();
    let mut high_privilege = false;
    let mut run_levels = Vec::new();
    let mut principals = Vec::new();
    let mut principal_node = root
        .children()
        .find(|child| child.is_element() && child.tag_name().name() == "Principals");
    if let Some(node) = principal_node.as_mut() {
        for principal in element_children(*node, "Principal") {
            let run_level = child_text(principal, "RunLevel").unwrap_or_default();
            if run_level.eq_ignore_ascii_case("HighestAvailable") {
                high_privilege = true;
            }
            if !run_level.is_empty() {
                run_levels.push(run_level);
            }
            if let Some(user) = child_text(principal, "UserId") {
                principals.push(user);
            }
        }
    }
    let mut repetition = false;
    let mut repetition_intervals = Vec::new();
    let mut trigger_count = 0usize;
    let mut triggers = root
        .children()
        .find(|child| child.is_element() && child.tag_name().name() == "Triggers");
    if let Some(node) = triggers.as_mut() {
        for trigger in node.children().filter(|child| child.is_element()) {
            trigger_count += 1;
            if child_bool(trigger, "Enabled") == Some(false) {
                continue;
            }
            if let Some(rep) = trigger
                .descendants()
                .find(|child| child.is_element() && child.tag_name().name() == "Repetition")
                && let Some(interval) = child_text(rep, "Interval")
            {
                repetition_intervals.push(interval.clone());
                if duration_minutes(&interval).is_some_and(|minutes| minutes <= 15.0) {
                    repetition = true;
                }
            }
        }
    }
    let mut launch = LaunchSpec::default();
    let mut facts = Vec::new();
    let mut encoded = false;
    let mut script_host = false;
    let mut action_count = 0usize;
    let mut com_handlers = 0usize;
    let mut com_handler_ids = Vec::new();
    let mut actions = root
        .children()
        .find(|child| child.is_element() && child.tag_name().name() == "Actions");
    if let Some(node) = actions.as_mut() {
        for action in node.children().filter(|child| child.is_element()) {
            match action.tag_name().name() {
                "Exec" => {
                    action_count += 1;
                    let command = child_text(action, "Command").unwrap_or_default();
                    let arguments = child_text(action, "Arguments").unwrap_or_default();
                    if command.trim().is_empty() {
                        continue;
                    }
                    let working = child_text(action, "WorkingDirectory");
                    let expanded_command = expand_windows_path(&command, env);
                    let display = if arguments.is_empty() {
                        expanded_command.clone()
                    } else {
                        format!("{expanded_command} {arguments}")
                    };
                    let parsed = make_launch(
                        &expanded_command,
                        &arguments,
                        working.as_deref(),
                        Some(&display),
                    );
                    let executable_directory = parsed
                        .executable
                        .as_deref()
                        .and_then(|executable| Path::new(executable).parent())
                        .map(Path::to_path_buf);
                    if launch.command_line.is_empty() {
                        launch.command_line = display.clone();
                    } else {
                        launch.command_line.push_str(" ; ");
                        launch.command_line.push_str(&display);
                    }
                    for mut target in parsed.targets {
                        if target.role == TargetRole::Module
                            && !is_absolute_windows_path(&target.path)
                            && let Some(directory) = &executable_directory
                        {
                            target.path =
                                directory.join(&target.path).to_string_lossy().to_string();
                        }
                        if target.reason == "启动命令" {
                            target.reason = format!("任务动作 #{action_count}");
                        }
                        launch.add_target(target.path, target.role, target.reason);
                    }
                    for argument in parsed.arguments {
                        if !launch.arguments.contains(&argument) {
                            launch.arguments.push(argument);
                        }
                    }
                    if launch.executable.is_none() {
                        launch.executable = parsed.executable.clone();
                    }
                    if launch.working_directory.is_none() {
                        launch.working_directory = working;
                    }
                    let arg_tokens = split_command_line(&arguments);
                    if has_encoded_powershell(&display, &arg_tokens) {
                        encoded = true;
                        let decoded = extract_encoded_payload(&arg_tokens);
                        let summary = match &decoded {
                            Some(value) => format!(
                                "任务动作使用编码 PowerShell 命令。仅解码供查看（未执行）：{}",
                                value.chars().take(1200).collect::<String>()
                            ),
                            None => "任务动作使用编码 PowerShell 命令，解码失败；未执行。".into(),
                        };
                        facts.push(
                            EntryFact::new("task.encoded_command", summary, path.to_string_lossy())
                                .with_data(serde_json::json!({ "decoded": decoded })),
                        );
                    }
                    if is_script_host(parsed.executable.as_deref().unwrap_or(&expanded_command)) {
                        script_host = true;
                    }
                }
                "ComHandler" => {
                    action_count += 1;
                    com_handlers += 1;
                    if let Some(class_id) = child_text(action, "ClassId")
                        && let Some(class_id) = normalize_com_clsid(&class_id)
                    {
                        com_handler_ids.push(class_id);
                    }
                }
                _ => {}
            }
        }
    }
    let effective_name = normalize_task_name(
        &registration
            .and_then(|node| child_text(node, "URI"))
            .unwrap_or_else(|| task_name.to_string()),
    );
    let mut metadata = BTreeMap::new();
    metadata.insert("task.name".into(), effective_name.clone());
    metadata.insert("task.author".into(), author.clone());
    metadata.insert("task.date".into(), date.clone());
    metadata.insert("task.hidden".into(), hidden.to_string());
    metadata.insert("task.high_privilege".into(), high_privilege.to_string());
    metadata.insert("task.triggers".into(), trigger_count.to_string());
    metadata.insert("task.actions".into(), action_count.to_string());
    metadata.insert("task.com_handlers".into(), com_handlers.to_string());
    if !com_handler_ids.is_empty() {
        metadata.insert("task.com_handler_ids".into(), com_handler_ids.join(","));
    }
    if !run_levels.is_empty() {
        metadata.insert("task.run_level".into(), run_levels.join(", "));
    }
    if !principals.is_empty() {
        metadata.insert("task.principal".into(), principals.join(", "));
    }
    if !repetition_intervals.is_empty() {
        metadata.insert(
            "task.repetition_interval".into(),
            repetition_intervals.join(", "),
        );
    }
    if hidden {
        facts.push(EntryFact::new(
            "task.hidden",
            "任务定义设置 Hidden=true",
            path.to_string_lossy(),
        ));
    }
    if high_privilege {
        facts.push(EntryFact::new(
            "task.high_privilege",
            "任务使用 HighestAvailable 运行级别",
            path.to_string_lossy(),
        ));
    }
    if repetition {
        facts.push(EntryFact::new(
            "task.repetition",
            format!(
                "任务存在不超过 15 分钟的重复间隔：{}",
                repetition_intervals.join("、")
            ),
            path.to_string_lossy(),
        ));
    }
    if script_host {
        facts.push(EntryFact::new(
            "task.action_script_host",
            "任务动作使用脚本宿主或命令解释器",
            path.to_string_lossy(),
        ));
    }
    if encoded {
        // Already added while reading the action. Nothing to do here.
    }
    let description_text = if description.is_empty() {
        format!("计划任务定义：{effective_name}")
    } else {
        format!("{description}（计划任务 {effective_name}）")
    };
    let mut item = CollectedEntry::new(StartupEntry {
        id: String::new(),
        source: SourceKind::ScheduledTask,
        scope: Scope::System,
        name: effective_name,
        description: description_text,
        origin: path.to_string_lossy().to_string(),
        enabled: true,
        launch,
        metadata: metadata
            .into_iter()
            .map(|(key, value)| (key, sanitize_text(&value)))
            .collect(),
    });
    item.facts = facts;
    Ok(Some(item))
}

fn duration_minutes(value: &str) -> Option<f64> {
    let value = value.trim();
    let mut rest = value.strip_prefix('P')?;
    let mut in_time = false;
    let mut total = 0.0f64;
    let mut any = false;
    while !rest.is_empty() {
        if let Some(next) = rest.strip_prefix('T') {
            in_time = true;
            rest = next;
            continue;
        }
        let number_end = rest
            .find(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
            .unwrap_or(rest.len());
        if number_end == 0 {
            return None;
        }
        let number: f64 = rest[..number_end].parse().ok()?;
        rest = &rest[number_end..];
        let designator = rest.chars().next()?;
        rest = &rest[designator.len_utf8()..];
        let multiplier = match (in_time, designator) {
            (false, 'D') => 1440.0,
            (false, 'W') => 10080.0,
            (true, 'H') => 60.0,
            (true, 'M') => 1.0,
            (true, 'S') => 1.0 / 60.0,
            _ => return None,
        };
        total += number * multiplier;
        any = true;
    }
    any.then_some(total)
}

fn extract_encoded_payload(arguments: &[String]) -> Option<String> {
    let mut payload = None;
    for (index, arg) in arguments.iter().enumerate() {
        let lower = arg.to_ascii_lowercase();
        for prefix in [
            "-encodedcommand:",
            "-enc:",
            "-encodedcommand",
            "-enc",
            "-ec",
            "-e",
        ] {
            if lower == prefix {
                payload = arguments.get(index + 1).cloned();
                break;
            }
            if lower.starts_with(prefix) && prefix.ends_with(':') && arg.len() > prefix.len() {
                payload = Some(arg[prefix.len()..].to_string());
                break;
            }
        }
        if payload.is_some() {
            break;
        }
    }
    let payload = payload?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(payload.trim())
        .ok()?;
    let decoded = if bytes.len() >= 2 && bytes.len() % 2 == 0 {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16(&units)
            .ok()
            .map(|text| text.trim_matches('\0').to_string())
            .filter(|text| !text.is_empty())
            .or_else(|| Some(String::from_utf8_lossy(&bytes).to_string()))
    } else {
        Some(String::from_utf8_lossy(&bytes).to_string())
    };
    decoded.map(|text| sanitize_text(&text).chars().take(4000).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_utf16(text: &str, little_endian: bool, with_bom: bool) -> Vec<u8> {
        let mut bytes = Vec::new();
        if with_bom {
            bytes.extend_from_slice(if little_endian {
                &[0xFF, 0xFE]
            } else {
                &[0xFE, 0xFF]
            });
        }
        for unit in text.encode_utf16() {
            let pair = if little_endian {
                unit.to_le_bytes()
            } else {
                unit.to_be_bytes()
            };
            bytes.extend_from_slice(&pair);
        }
        bytes
    }

    #[test]
    fn parses_iso_durations() {
        assert_eq!(duration_minutes("PT5M"), Some(5.0));
        assert_eq!(duration_minutes("PT1H"), Some(60.0));
        assert_eq!(duration_minutes("P1D"), Some(1440.0));
        assert_eq!(duration_minutes("bad"), None);
    }

    #[test]
    fn registry_run_origin_uses_a_single_separator_before_the_value_name() {
        let origin = registry_run_origin(
            "HKCU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "BaiduYunDetect",
        );
        assert_eq!(
            origin,
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\BaiduYunDetect"
        );
        assert!(!origin.contains(r"\\"));
    }

    #[test]
    fn decodes_task_xml_from_utf8_and_utf16_files() {
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>微软示例</Author><Description>任务编码测试</Description></RegistrationInfo>
  <Settings><Enabled>false</Enabled></Settings>
  <Actions Context="Author"><Exec><Command>C:\Windows\System32\cmd.exe</Command><Arguments>/c echo 你好</Arguments></Exec></Actions>
</Task>"#;
        assert_eq!(
            decode_task_xml_bytes(xml.as_bytes()).unwrap(),
            xml,
            "plain UTF-8"
        );

        let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
        utf8_bom.extend_from_slice(xml.as_bytes());
        assert_eq!(decode_task_xml_bytes(&utf8_bom).unwrap(), xml, "UTF-8 BOM");

        for little_endian in [true, false] {
            for with_bom in [true, false] {
                let bytes = encode_utf16(xml, little_endian, with_bom);
                let decoded = decode_task_xml_bytes(&bytes).unwrap();
                assert_eq!(
                    decoded,
                    xml,
                    "UTF-16 {} with_bom={with_bom}",
                    if little_endian { "LE" } else { "BE" }
                );
                let parsed = parse_task_xml(&decoded, Path::new("encoded-task.xml"), "Demo", &[])
                    .expect("UTF-16 task XML should parse");
                assert!(
                    parsed.is_none(),
                    "disabled UTF-16 task must not become a startup item"
                );
            }
        }
    }

    #[test]
    fn decodes_legacy_xml_declared_encodings_and_rejects_unknown_bytes() {
        let windows_1252_xml = r#"<?xml version="1.0" encoding="windows-1252"?><Task><RegistrationInfo><Description>café</Description></RegistrationInfo><Settings><Enabled>false</Enabled></Settings><Actions/></Task>"#;
        let (encoded, _, had_errors) = encoding_rs::WINDOWS_1252.encode(windows_1252_xml);
        assert!(!had_errors);
        assert!(std::str::from_utf8(&encoded).is_err());
        let decoded = decode_task_xml_bytes(&encoded).unwrap();
        assert_eq!(decoded, windows_1252_xml);
        assert!(
            parse_task_xml(&decoded, Path::new("legacy.xml"), "Demo", &[])
                .unwrap()
                .is_none()
        );

        let gbk_xml = r#"<?xml version="1.0" encoding="GBK"?><Task><RegistrationInfo><Description>中文任务</Description></RegistrationInfo><Settings><Enabled>false</Enabled></Settings><Actions/></Task>"#;
        let (encoded, _, had_errors) = encoding_rs::GBK.encode(gbk_xml);
        assert!(!had_errors);
        let decoded = decode_task_xml_bytes(&encoded).unwrap();
        assert_eq!(decoded, gbk_xml);
        assert!(
            parse_task_xml(&decoded, Path::new("gbk.xml"), "Demo", &[])
                .unwrap()
                .is_none()
        );

        let odd_utf16 = [0xFF, 0xFE, 0x41];
        let error = decode_task_xml_bytes(&odd_utf16).unwrap_err();
        assert!(error.contains("UTF-16LE") && error.contains("无法解码"));

        let unknown = b"<?xml version=\"1.0\"?><Task>\xFF</Task>";
        let error = decode_task_xml_bytes(unknown).unwrap_err();
        assert!(error.contains("无法确定编码"));
    }

    #[test]
    fn normalizes_task_names_and_resolves_relative_rundll32_modules() {
        let xml = r#"<Task><Settings><Enabled>true</Enabled></Settings><Actions Context="Author"><Exec><Command>C:\Windows\System32\rundll32.exe</Command><Arguments>bfe.dll,EntryPoint</Arguments></Exec></Actions></Task>"#;
        let item = parse_task_xml(
            xml,
            Path::new(r"C:\Windows\System32\Tasks\Microsoft\Windows\Demo"),
            r"Microsoft\Windows\Demo",
            &[],
        )
        .unwrap()
        .unwrap();
        assert_eq!(item.entry.name, r"\Microsoft\Windows\Demo");
        assert!(item.entry.launch.targets.iter().any(|target| {
            target.role == TargetRole::Module
                && target
                    .path
                    .eq_ignore_ascii_case(r"C:\Windows\System32\bfe.dll")
        }));
    }

    #[test]
    fn parses_com_handler_class_ids_and_normalizes_them() {
        let xml = r#"<Task><Settings><Enabled>true</Enabled></Settings><Actions Context="Author"><ComHandler><ClassId>{900be39d-6be8-461a-bc4d-b0fa71f5ecb1}</ClassId></ComHandler></Actions></Task>"#;
        let item = parse_task_xml(xml, Path::new("task.xml"), "Demo", &[])
            .unwrap()
            .unwrap();
        assert_eq!(
            item.entry.metadata["task.com_handler_ids"],
            "{900BE39D-6BE8-461A-BC4D-B0FA71F5ECB1}"
        );
        assert_eq!(item.entry.metadata["task.com_handlers"], "1");
        assert!(normalize_com_clsid("not-a-guid").is_none());
    }

    #[test]
    fn resolves_registered_com_handler_server_when_present() {
        let env: Vec<(String, String)> = std::env::vars().collect();
        let Some(path) = resolve_com_handler_server("{900BE39D-6BE8-461A-BC4D-B0FA71F5ECB1}", &env)
        else {
            return;
        };
        assert!(path.to_ascii_lowercase().ends_with(r"\system32\wdi.dll"));
    }

    fn registry_entry(view: &str, name: &str, command: &str) -> CollectedEntry {
        let mut metadata = BTreeMap::new();
        metadata.insert(
            "registry.key".into(),
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
        );
        metadata.insert("registry.value".into(), name.into());
        metadata.insert("registry.view".into(), view.into());
        CollectedEntry::new(StartupEntry {
            id: String::new(),
            source: SourceKind::RegistryRun,
            scope: Scope::User,
            name: name.into(),
            description: "Run 注册表值".into(),
            origin: format!(r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\{name}"),
            enabled: true,
            launch: make_launch_from_line(command, None),
            metadata,
        })
    }

    #[test]
    fn identical_32_and_64_bit_registry_views_are_merged() {
        let command = r#""C:\Program Files\App\app.exe" --startup"#;
        let merged = merge_identical_registry_view_entries(vec![
            registry_entry("64", "App", command),
            registry_entry("32", "App", command),
            registry_entry("64", "Other", r"C:\Program Files\Other\other.exe"),
            registry_entry("32", "App", r#""C:\Program Files\App\app.exe" --different"#),
        ]);
        assert_eq!(merged.len(), 3);
        let app = merged
            .iter()
            .find(|entry| entry.entry.name == "App" && entry.entry.launch.command_line == command)
            .unwrap();
        assert_eq!(app.entry.metadata["registry.view"], "64,32");
        assert!(merged.iter().any(|entry| {
            entry.entry.name == "App"
                && entry.entry.launch.command_line.ends_with("--different")
                && entry.entry.metadata["registry.view"] == "32"
        }));
        assert!(
            merged.iter().any(|entry| entry.entry.name == "Other"
                && entry.entry.metadata["registry.view"] == "64")
        );
    }

    #[test]
    fn parses_task_definition_and_encoded_command() {
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>Example</Author><Description>demo</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><Repetition><Interval>PT1M</Interval></Repetition></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><Enabled>true</Enabled><Hidden>true</Hidden></Settings>
  <Actions Context="Author"><Exec><Command>powershell.exe</Command><Arguments>-NoProfile -EncodedCommand SQBFAFgA</Arguments></Exec></Actions>
</Task>"#;
        let item = parse_task_xml(
            xml,
            Path::new(r"C:\Windows\System32\Tasks\Demo"),
            "Demo",
            &[],
        )
        .unwrap()
        .unwrap();
        assert!(item.facts.iter().any(|fact| fact.kind == "task.hidden"));
        assert!(
            item.facts
                .iter()
                .any(|fact| fact.kind == "task.high_privilege")
        );
        assert!(item.facts.iter().any(|fact| fact.kind == "task.repetition"));
        let encoded = item
            .facts
            .iter()
            .find(|fact| fact.kind == "task.encoded_command")
            .unwrap();
        assert_eq!(encoded.data["decoded"], "IEX");
    }

    #[test]
    fn disabled_task_is_not_a_startup_item() {
        let xml = r#"<Task><Settings><Enabled>false</Enabled></Settings><Actions/></Task>"#;
        assert!(
            parse_task_xml(xml, Path::new("x"), "x", &[])
                .unwrap()
                .is_none()
        );
    }
}
