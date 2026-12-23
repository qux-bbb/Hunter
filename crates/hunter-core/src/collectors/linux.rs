use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::collectors::command::{is_script_host, make_launch, make_launch_from_line};
use crate::model::{
    CollectedEntry, Collection, Coverage, CoverageStatus, LaunchSpec, Scope, SourceKind,
    StartupEntry, TargetRole,
};
use crate::util::{sanitize_text, split_command_line};

#[derive(Debug, Clone)]
pub struct LinuxRoots {
    pub etc: PathBuf,
    pub run: PathBuf,
    pub usr_lib: PathBuf,
    pub home: Option<PathBuf>,
    pub var_spool_cron: PathBuf,
    pub systemd_system: Vec<PathBuf>,
    pub systemd_user: Vec<PathBuf>,
    pub etc_xdg_autostart: PathBuf,
}

impl LinuxRoots {
    pub fn actual() -> Self {
        let etc = PathBuf::from("/etc");
        let run = PathBuf::from("/run");
        let usr_lib = PathBuf::from("/usr/lib");
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let systemd_system = vec![
            etc.join("systemd/system"),
            run.join("systemd/system"),
            usr_lib.join("systemd/system"),
        ];
        let mut systemd_user = vec![
            PathBuf::from("/etc/systemd/user"),
            PathBuf::from("/usr/lib/systemd/user"),
        ];
        if let Some(home) = &home {
            systemd_user.insert(0, home.join(".config/systemd/user"));
        }
        Self {
            etc: etc.clone(),
            run,
            usr_lib,
            home,
            var_spool_cron: PathBuf::from("/var/spool/cron"),
            systemd_system,
            systemd_user,
            etc_xdg_autostart: etc.join("xdg/autostart"),
        }
    }
}

#[derive(Debug, Default)]
struct UnitText {
    description: String,
    exec_starts: Vec<String>,
    unit_option: Option<String>,
    on_calendar: Vec<String>,
    on_boot: Vec<String>,
}

fn collect_linux_inner(roots: &LinuxRoots) -> Collection {
    let mut collection = Collection::default();
    let systemd = collect_systemd(
        &roots.systemd_system,
        false,
        Scope::System,
        "systemd-system",
    );
    collection.extend(systemd);
    let user = collect_systemd(&roots.systemd_user, true, Scope::User, "systemd-user");
    collection.extend(user);
    collection.extend(collect_xdg(roots));
    collection.extend(collect_cron(roots));
    collection.extend(collect_rc_local(roots));
    collection.extend(collect_sysv(roots));
    collection
}

pub fn collect_linux(roots: &LinuxRoots) -> Collection {
    collect_linux_inner(roots)
}

fn coverage(source: &str, checked: usize, errors: &[String], notes: &str) -> Coverage {
    if errors.is_empty() {
        Coverage {
            source: source.into(),
            important: true,
            status: CoverageStatus::Complete,
            checked,
            note: notes.into(),
        }
    } else {
        Coverage {
            source: source.into(),
            important: true,
            status: CoverageStatus::Partial,
            checked,
            note: format!(
                "部分位置无法读取（{}）；{}",
                errors
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("；"),
                notes
            ),
        }
    }
}

fn read_dir_optional(path: &Path, errors: &mut Vec<String>) -> Vec<fs::DirEntry> {
    match fs::read_dir(path) {
        Ok(entries) => entries
            .filter_map(|entry| match entry {
                Ok(value) => Some(value),
                Err(error) => {
                    errors.push(format!("{}：{error}", path.display()));
                    None
                }
            })
            .collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            errors.push(format!("{}：{error}", path.display()));
            Vec::new()
        }
    }
}

fn collect_systemd(dirs: &[PathBuf], user: bool, scope: Scope, source_label: &str) -> Collection {
    let mut collection = Collection::default();
    let mut errors = Vec::new();
    let mut wanted: BTreeMap<String, PathBuf> = BTreeMap::new();
    for dir in dirs {
        for entry in read_dir_optional(dir, &mut errors) {
            let is_link = entry
                .file_type()
                .map(|file_type| file_type.is_symlink())
                .unwrap_or(false);
            let name = entry.file_name().to_string_lossy().to_string();
            if is_link && is_unit_name(&name) {
                // Direct enablement symlinks (ubuntu aliases) are uncommon but
                // are also activation points.
                if !entry.path().is_dir() {
                    wanted.entry(name).or_insert_with(|| entry.path());
                }
                continue;
            }
            if !(name.ends_with(".wants") || name.ends_with(".requires")) {
                continue;
            }
            let path = entry.path();
            for link in read_dir_optional(&path, &mut errors) {
                let unit_name = link.file_name().to_string_lossy().to_string();
                if is_unit_name(&unit_name) {
                    wanted.entry(unit_name).or_insert_with(|| link.path());
                }
            }
        }
    }
    let mut seen_services: BTreeSet<String> = BTreeSet::new();
    let mut checked = 0usize;
    for (name, link) in &wanted {
        checked += 1;
        let Some((unit_path, unit)) = load_unit(dirs, name, Some(link), &mut errors) else {
            continue;
        };
        if name.ends_with(".service") {
            add_systemd_service(
                &mut collection,
                &unit_path,
                name,
                &unit,
                scope,
                &format!("由 {} 启用", link.display()),
                &mut seen_services,
            );
        } else if name.ends_with(".timer") {
            let associated = unit
                .unit_option
                .clone()
                .unwrap_or_else(|| name.replace(".timer", ".service"));
            let mut metadata = BTreeMap::new();
            metadata.insert("systemd.unit".into(), name.clone());
            metadata.insert("systemd.link".into(), link.to_string_lossy().to_string());
            metadata.insert(
                "systemd.unit_file".into(),
                unit_path.to_string_lossy().to_string(),
            );
            metadata.insert("systemd.trigger".into(), "timer".into());
            if !unit.on_calendar.is_empty() {
                metadata.insert("systemd.on_calendar".into(), unit.on_calendar.join(" | "));
            }
            if !unit.on_boot.is_empty() {
                metadata.insert("systemd.on_boot".into(), unit.on_boot.join(" | "));
            }
            metadata.insert("systemd.triggers_unit".into(), associated.clone());
            collection.entries.push(CollectedEntry::new(StartupEntry {
                id: String::new(),
                source: SourceKind::SystemdTimer,
                scope,
                name: name.clone(),
                description: if unit.description.is_empty() {
                    "已启用的 systemd 定时器".into()
                } else {
                    unit.description.clone()
                },
                origin: unit_path.to_string_lossy().to_string(),
                enabled: true,
                launch: LaunchSpec::default(),
                metadata,
            }));
            if let Some((service_path, service)) = load_unit(dirs, &associated, None, &mut errors) {
                add_systemd_service(
                    &mut collection,
                    &service_path,
                    &associated,
                    &service,
                    scope,
                    &format!("由定时器 {name} 触发"),
                    &mut seen_services,
                );
            }
        } else {
            let associated = unit.unit_option.clone().unwrap_or_else(|| {
                name.replace(".socket", ".service")
                    .replace(".path", ".service")
            });
            let mut metadata = BTreeMap::new();
            metadata.insert("systemd.unit".into(), name.clone());
            metadata.insert("systemd.link".into(), link.to_string_lossy().to_string());
            metadata.insert(
                "systemd.unit_file".into(),
                unit_path.to_string_lossy().to_string(),
            );
            metadata.insert("systemd.triggers_unit".into(), associated.clone());
            collection.entries.push(CollectedEntry::new(StartupEntry {
                id: String::new(),
                source: SourceKind::SystemdActivation,
                scope,
                name: name.clone(),
                description: if unit.description.is_empty() {
                    "已启用的 systemd 激活单元".into()
                } else {
                    unit.description.clone()
                },
                origin: unit_path.to_string_lossy().to_string(),
                enabled: true,
                launch: LaunchSpec::default(),
                metadata,
            }));
            if let Some((service_path, service)) = load_unit(dirs, &associated, None, &mut errors) {
                add_systemd_service(
                    &mut collection,
                    &service_path,
                    &associated,
                    &service,
                    scope,
                    &format!("由激活单元 {name} 触发"),
                    &mut seen_services,
                );
            }
        }
    }
    let note = if user {
        "当前用户的 systemd 用户单元；不含其他用户的用户管理器"
    } else {
        "系统和已启用的单元；未模拟每个发行版的 preset 行为"
    };
    collection
        .coverage
        .push(coverage(source_label, checked, &errors, note));
    collection
}

fn is_unit_name(name: &str) -> bool {
    [".service", ".timer", ".socket", ".path"]
        .iter()
        .any(|extension| name.ends_with(extension))
}

fn add_systemd_service(
    collection: &mut Collection,
    unit_path: &Path,
    name: &str,
    unit: &UnitText,
    scope: Scope,
    activation: &str,
    seen: &mut BTreeSet<String>,
) {
    if !seen.insert(name.to_string()) {
        return;
    }
    let mut launch = LaunchSpec::default();
    let mut targets: BTreeSet<(String, String)> = BTreeSet::new();
    for exec in &unit.exec_starts {
        // systemd allows one-character prefixes such as `-` and `@`.
        let cleaned = exec.trim_start_matches(['-', '@', ':', '+', '!']);
        let tokens = split_command_line(cleaned);
        let Some(executable) = tokens.first() else {
            continue;
        };
        let args = tokens
            .iter()
            .skip(1)
            .map(|arg| quote_arg(arg))
            .collect::<Vec<_>>()
            .join(" ");
        let parsed = make_launch(executable, &args, None, Some(exec));
        if launch.command_line.is_empty() {
            launch.command_line = exec.clone();
        }
        for target in parsed.targets {
            let key = (target.path.clone(), target.role.label().to_string());
            if targets.insert(key) {
                launch.targets.push(target);
            }
        }
        for arg in parsed.arguments {
            if !launch.arguments.contains(&arg) {
                launch.arguments.push(arg);
            }
        }
        if launch.executable.is_none() {
            launch.executable = parsed.executable;
        }
    }
    let mut metadata = BTreeMap::new();
    metadata.insert("systemd.unit".into(), name.to_string());
    metadata.insert(
        "systemd.unit_file".into(),
        unit_path.to_string_lossy().to_string(),
    );
    metadata.insert("systemd.activation".into(), activation.to_string());
    if !unit.exec_starts.is_empty() {
        metadata.insert("systemd.exec_start".into(), unit.exec_starts.join(" | "));
    }
    collection.entries.push(CollectedEntry::new(StartupEntry {
        id: String::new(),
        source: SourceKind::SystemdService,
        scope,
        name: name.to_string(),
        description: if unit.description.is_empty() {
            "已启用的 systemd 服务".into()
        } else {
            unit.description.clone()
        },
        origin: unit_path.to_string_lossy().to_string(),
        enabled: true,
        launch,
        metadata,
    }));
}

fn quote_arg(arg: &str) -> String {
    if arg.is_empty()
        || arg
            .chars()
            .any(|ch| ch.is_whitespace() || ch == '"' || ch == '\'')
    {
        format!("\"{}\"", arg.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        arg.to_string()
    }
}

fn load_unit(
    dirs: &[PathBuf],
    name: &str,
    link: Option<&Path>,
    errors: &mut Vec<String>,
) -> Option<(PathBuf, UnitText)> {
    let unit_path = if let Some(link) = link {
        match fs::read_link(link) {
            Ok(target) => {
                let target = if target.is_absolute() {
                    target
                } else {
                    link.parent().unwrap_or(Path::new(".")).join(target)
                };
                if target.to_string_lossy() == "/dev/null" {
                    return None; // masked unit is not active
                }
                if target.exists() {
                    target
                } else {
                    find_unit_file(dirs, name)?
                }
            }
            Err(_) => find_unit_file(dirs, name)?,
        }
    } else {
        find_unit_file(dirs, name)?
    };
    let text = match fs::read_to_string(&unit_path) {
        Ok(value) => value,
        Err(error) => {
            errors.push(format!("{}：{error}", unit_path.display()));
            return None;
        }
    };
    let mut combined = text;
    // Load drop-ins in ascending precedence: vendor, local, then runtime.
    let mut dropins: Vec<(String, usize, PathBuf)> = Vec::new();
    for (priority, dir) in dirs.iter().enumerate().rev() {
        let dropin_dir = dir.join(format!("{name}.d"));
        for entry in read_dir_optional(&dropin_dir, errors) {
            let filename = entry.file_name().to_string_lossy().to_string();
            if filename.ends_with(".conf") {
                dropins.push((filename, priority, entry.path()));
            }
        }
    }
    dropins.sort_by(|left, right| left.0.cmp(&right.0).then(left.1.cmp(&right.1)));
    for (_, _, path) in dropins {
        match fs::read_to_string(&path) {
            Ok(value) => {
                combined.push('\n');
                combined.push_str(&value);
            }
            Err(error) => errors.push(format!("{}：{error}", path.display())),
        }
    }
    let parsed = parse_unit_text(&combined);
    Some((unit_path, parsed))
}

fn find_unit_file(dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    dirs.iter()
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
}

fn parse_unit_text(text: &str) -> UnitText {
    let mut out = UnitText::default();
    let mut section = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match (section.as_str(), key) {
            ("Unit", "Description") => out.description = sanitize_text(value),
            ("Service", "ExecStart") => {
                if value.is_empty() {
                    out.exec_starts.clear();
                } else {
                    out.exec_starts.push(sanitize_text(value));
                }
            }
            ("Timer", "Unit") => {
                if !value.is_empty() {
                    out.unit_option = Some(value.to_string());
                }
            }
            ("Timer", "OnCalendar") if !value.is_empty() => {
                out.on_calendar.push(sanitize_text(value));
            }
            ("Timer", "OnBootSec" | "OnStartupSec") if !value.is_empty() => {
                out.on_boot.push(sanitize_text(value));
            }
            _ => {}
        }
    }
    out
}

fn collect_xdg(roots: &LinuxRoots) -> Collection {
    let mut collection = Collection::default();
    let mut errors = Vec::new();
    let mut files: BTreeMap<String, (PathBuf, bool)> = BTreeMap::new();
    for entry in read_dir_optional(&roots.etc_xdg_autostart, &mut errors) {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".desktop") {
            files.entry(name).or_insert_with(|| (entry.path(), false));
        }
    }
    if let Some(home) = &roots.home {
        for entry in read_dir_optional(&home.join(".config/autostart"), &mut errors) {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".desktop") {
                files.insert(name, (entry.path(), true));
            }
        }
    }
    let mut checked = 0usize;
    for (filename, (path, is_user)) in files {
        checked += 1;
        let text = match fs::read_to_string(&path) {
            Ok(value) => value,
            Err(error) => {
                errors.push(format!("{}：{error}", path.display()));
                continue;
            }
        };
        let fields = parse_desktop_entry(&text);
        if fields
            .get("Hidden")
            .is_some_and(|value| value.eq_ignore_ascii_case("true"))
            || fields
                .get("X-GNOME-Autostart-enabled")
                .is_some_and(|value| value.eq_ignore_ascii_case("false"))
        {
            continue;
        }
        let Some(exec) = fields.get("Exec") else {
            continue;
        };
        let cleaned = clean_desktop_exec(exec);
        let launch = make_launch_from_line(&cleaned, None);
        let mut metadata = BTreeMap::new();
        metadata.insert("xdg.file".into(), path.to_string_lossy().to_string());
        if let Some(only) = fields.get("OnlyShowIn") {
            metadata.insert("xdg.only_show_in".into(), only.clone());
        }
        if let Some(not) = fields.get("NotShowIn") {
            metadata.insert("xdg.not_show_in".into(), not.clone());
        }
        collection.entries.push(CollectedEntry::new(StartupEntry {
            id: String::new(),
            source: SourceKind::XdgAutostart,
            scope: if is_user { Scope::User } else { Scope::System },
            name: fields
                .get("Name")
                .cloned()
                .unwrap_or_else(|| filename.clone()),
            description: fields.get("Comment").cloned().unwrap_or_default(),
            origin: path.to_string_lossy().to_string(),
            enabled: true,
            launch,
            metadata,
        }));
    }
    collection.coverage.push(coverage(
        "xdg-autostart",
        checked,
        &errors,
        "当前用户与 /etc/xdg 的可见桌面项；不评估 OnlyShowIn 对应的桌面会话",
    ));
    collection
}

fn parse_desktop_entry(text: &str) -> BTreeMap<String, String> {
    let mut fields = BTreeMap::new();
    let mut in_entry = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if in_entry
            && !line.starts_with('#')
            && let Some((key, value)) = line.split_once('=')
            && !key.contains('[')
        {
            fields.insert(key.trim().to_string(), sanitize_text(value.trim()));
        }
    }
    fields
}

fn clean_desktop_exec(exec: &str) -> String {
    split_command_line(exec)
        .into_iter()
        .filter(|token| {
            !matches!(
                token.as_str(),
                "%f" | "%F"
                    | "%u"
                    | "%U"
                    | "%i"
                    | "%c"
                    | "%k"
                    | "%d"
                    | "%D"
                    | "%n"
                    | "%N"
                    | "%v"
                    | "%m"
            )
        })
        .map(|token| {
            token
                .replace("%%", "%")
                .replace("%f", "")
                .replace("%F", "")
                .replace("%u", "")
                .replace("%U", "")
                .replace("%i", "")
                .replace("%c", "")
                .replace("%k", "")
        })
        .map(|token| {
            if token.contains(char::is_whitespace) {
                format!("\"{}\"", token.replace('"', "\\\""))
            } else {
                token
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn collect_cron(roots: &LinuxRoots) -> Collection {
    let mut collection = Collection::default();
    let mut errors = Vec::new();
    let mut checked = 0usize;
    let files = [
        (roots.etc.join("crontab"), true, Scope::System),
        (roots.etc.join("anacrontab"), true, Scope::System),
    ];
    for (path, system_format, scope) in files {
        if path.exists() {
            collect_cron_file(
                &path,
                system_format,
                scope,
                &mut collection,
                &mut errors,
                &mut checked,
            );
        }
    }
    for entry in read_dir_optional(&roots.etc.join("cron.d"), &mut errors) {
        let path = entry.path();
        if path.is_file() {
            collect_cron_file(
                &path,
                true,
                Scope::System,
                &mut collection,
                &mut errors,
                &mut checked,
            );
        }
    }
    for period in ["hourly", "daily", "weekly", "monthly"] {
        for entry in read_dir_optional(&roots.etc.join("cron").join(period), &mut errors) {
            let path = entry.path();
            if entry
                .file_type()
                .map(|kind| kind.is_file())
                .unwrap_or(false)
            {
                checked += 1;
                let launch = make_launch(&path.to_string_lossy(), "", None, None);
                collection.entries.push(CollectedEntry::new(StartupEntry {
                    id: String::new(),
                    source: SourceKind::Cron,
                    scope: Scope::System,
                    name: entry.file_name().to_string_lossy().to_string(),
                    description: format!("由 run-parts 在 cron.{period} 周期执行"),
                    origin: path.to_string_lossy().to_string(),
                    enabled: true,
                    launch,
                    metadata: BTreeMap::from([("cron.period".into(), period.to_string())]),
                }));
            }
        }
    }
    let spool = &roots.var_spool_cron;
    for entry in read_dir_optional(spool, &mut errors) {
        if entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "crontabs" || name == "tabs" {
                for user_file in read_dir_optional(&entry.path(), &mut errors) {
                    let path = user_file.path();
                    if path.is_file() {
                        collect_cron_file(
                            &path,
                            false,
                            Scope::User,
                            &mut collection,
                            &mut errors,
                            &mut checked,
                        );
                    }
                }
            }
        } else if entry.path().is_file() {
            // Red Hat family uses /var/spool/cron/<user> directly.
            collect_cron_file(
                &entry.path(),
                false,
                Scope::User,
                &mut collection,
                &mut errors,
                &mut checked,
            );
        }
    }
    collection.coverage.push(coverage(
        "cron",
        checked,
        &errors,
        "可见的系统与用户 crontab",
    ));
    collection
}

fn collect_cron_file(
    path: &Path,
    system_format: bool,
    scope: Scope,
    collection: &mut Collection,
    errors: &mut Vec<String>,
    checked: &mut usize,
) {
    let text = match fs::read_to_string(path) {
        Ok(value) => value,
        Err(error) => {
            errors.push(format!("{}：{error}", path.display()));
            return;
        }
    };
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.contains('=') {
            let key = line
                .split_once('=')
                .map(|(key, _)| key.trim())
                .unwrap_or("");
            if !key.is_empty()
                && key
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            {
                continue; // cron environment assignment
            }
        }
        let tokens = split_command_line(line);
        let (schedule, command, mut user) = if let Some(rest) = line.strip_prefix('@') {
            let mut parts = rest.splitn(3, char::is_whitespace);
            let special = parts.next().unwrap_or("");
            let next = parts.next().unwrap_or("");
            if system_format {
                let command = parts.next().unwrap_or("").trim();
                (
                    format!("@{special}"),
                    command.to_string(),
                    Some(next.to_string()),
                )
            } else {
                let command = line
                    .splitn(3, char::is_whitespace)
                    .nth(2)
                    .unwrap_or("")
                    .trim();
                (format!("@{special}"), command.to_string(), None)
            }
        } else {
            let take = if system_format { 6 } else { 5 };
            if tokens.len() <= take {
                continue;
            }
            let schedule = tokens[..5].join(" ");
            if system_format {
                (schedule, tokens[6..].join(" "), Some(tokens[5].clone()))
            } else {
                (schedule, tokens[5..].join(" "), None)
            }
        };
        if command.trim().is_empty() {
            continue;
        }
        *checked += 1;
        let launch = make_launch_from_line(&command, None);
        let mut metadata = BTreeMap::new();
        metadata.insert("cron.schedule".into(), sanitize_text(&schedule));
        metadata.insert("cron.line".into(), (index + 1).to_string());
        if let Some(user) = user.take() {
            metadata.insert("cron.user".into(), sanitize_text(&user));
        }
        collection.entries.push(CollectedEntry::new(StartupEntry {
            id: String::new(),
            source: SourceKind::Cron,
            scope,
            name: sanitize_text(&schedule),
            description: format!("{} 第 {} 行的 cron 命令", path.display(), index + 1),
            origin: format!("{}:{}", path.display(), index + 1),
            enabled: true,
            launch,
            metadata,
        }));
    }
}

fn collect_rc_local(roots: &LinuxRoots) -> Collection {
    let mut collection = Collection::default();
    let mut checked = 0usize;
    let mut errors = Vec::new();
    let mut candidates = vec![roots.etc.join("rc.local")];
    candidates.push(roots.etc.join("rc.d/rc.local"));
    for path in candidates {
        let text = match fs::read_to_string(&path) {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                errors.push(format!("{}：{error}", path.display()));
                continue;
            }
        };
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line == "exit 0" {
                continue;
            }
            if line.starts_with("if ")
                || line.starts_with("fi")
                || line.starts_with("then")
                || line.starts_with("else")
                || line.starts_with("elif ")
                || line.ends_with("then")
            {
                continue;
            }
            checked += 1;
            let launch = make_launch_from_line(line, None);
            collection.entries.push(CollectedEntry::new(StartupEntry {
                id: String::new(),
                source: SourceKind::RcLocal,
                scope: Scope::System,
                name: format!("rc.local:{}", index + 1),
                description: "rc.local 中的启动命令".into(),
                origin: format!("{}:{}", path.display(), index + 1),
                enabled: true,
                launch,
                metadata: BTreeMap::new(),
            }));
        }
    }
    collection
        .coverage
        .push(coverage("rc-local", checked, &errors, "常见 rc.local 路径"));
    collection
}

fn collect_sysv(roots: &LinuxRoots) -> Collection {
    let mut collection = Collection::default();
    let mut checked = 0usize;
    let mut errors = Vec::new();
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let rc_root = roots.etc.join("rc2.d");
    // Scan every rcN.d. Directory names are read from some common roots plus
    // the immediate rc?.d siblings of rc2.d.
    let parent = rc_root.parent().unwrap_or(&roots.etc);
    let mut dirs: Vec<PathBuf> = vec![rc_root.clone()];
    for entry in read_dir_optional(parent, &mut errors) {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("rc") && name.ends_with(".d") && name.len() <= 8 {
            let path = entry.path();
            if path != rc_root {
                dirs.push(path);
            }
        }
    }
    dirs.sort();
    for dir in dirs {
        for entry in read_dir_optional(&dir, &mut errors) {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with('S') {
                continue;
            }
            let path = entry.path();
            let target = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if !seen.insert(target.clone()) {
                continue;
            }
            checked += 1;
            collection.entries.push(CollectedEntry::new(StartupEntry {
                id: String::new(),
                source: SourceKind::SysVInit,
                scope: Scope::System,
                name: name.clone(),
                description: "SysV 启动链接".into(),
                origin: path.to_string_lossy().to_string(),
                enabled: true,
                launch: make_launch(&target.to_string_lossy(), "", None, None),
                metadata: BTreeMap::from([(
                    "sysv.script".into(),
                    target.to_string_lossy().to_string(),
                )]),
            }));
        }
    }
    collection.coverage.push(coverage(
        "sysv-init",
        checked,
        &errors,
        "仅 S* 启动链接；重复目标只列一次",
    ));
    collection
}

#[allow(dead_code)]
fn command_uses_script_host(launch: &LaunchSpec) -> bool {
    launch
        .targets
        .iter()
        .any(|target| target.role == TargetRole::Executable && is_script_host(&target.path))
}
