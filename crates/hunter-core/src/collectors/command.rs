use std::path::Path;

use crate::model::{LaunchSpec, TargetRole};
use crate::util::{path_from_text, split_command_line, unquote};

fn basename(path: &str) -> String {
    path.replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase()
}

fn strip_exe(name: &str) -> &str {
    name.strip_suffix(".exe").unwrap_or(name)
}

fn is_script_name(path: &str) -> bool {
    let lower = basename(path);
    [
        ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".bat", ".cmd", ".hta", ".sh",
        ".bash", ".zsh", ".py", ".pyw", ".rb", ".pl", ".php", ".jar",
    ]
    .iter()
    .any(|extension| lower.ends_with(extension))
}

/// Build a normalized launch description from a structured executable and
/// argument text. Relative paths are resolved against a supplied working
/// directory only; nothing is searched through PATH or expanded by a shell.
pub fn make_launch(
    executable: &str,
    arguments: &str,
    working_directory: Option<&str>,
    command_line: Option<&str>,
) -> LaunchSpec {
    let mut launch = LaunchSpec {
        command_line: command_line.map(str::to_string).unwrap_or_else(|| {
            if arguments.trim().is_empty() {
                executable.to_string()
            } else {
                format!("{executable} {arguments}")
            }
        }),
        ..LaunchSpec::default()
    };
    let cwd_path = working_directory
        .filter(|value| !value.trim().is_empty())
        .map(Path::new);
    let executable = unquote(executable.trim().trim_start_matches('@')).to_string();
    let args = split_command_line(arguments);
    let exe_base = strip_exe(&basename(&executable)).to_string();

    let mut effective = executable.clone();
    // `/usr/bin/env VAR=value command` and similar wrappers: the actual
    // program is the first non-assignment argument.
    if exe_base == "env" {
        if let Some((index, next)) = args
            .iter()
            .enumerate()
            .find(|(_, item)| !item.starts_with('-') && !item.contains('='))
        {
            effective = next.clone();
            // Keep the original command line; the wrapper is still a target.
            launch.arguments = args[index + 1..].to_vec();
        } else {
            launch.arguments = args.clone();
        }
    } else {
        launch.arguments = args.clone();
    }
    let effective_base = strip_exe(&basename(&effective)).to_string();
    let effective_args: Vec<String> = if exe_base == "env" {
        launch.arguments.clone()
    } else {
        args.clone()
    };
    launch.executable = Some(effective.clone());
    launch.working_directory = working_directory.map(str::to_string);

    let exe_role = if is_script_name(&effective) {
        TargetRole::Script
    } else {
        TargetRole::Executable
    };
    if !effective.trim().is_empty() {
        // A bare command name is kept as a fact, but probing it relative to
        // the process working directory would be misleading.
        let looks_pathlike = effective.contains('/') || effective.contains('\\');
        let display = if looks_pathlike {
            path_from_text(&effective, cwd_path)
                .to_string_lossy()
                .to_string()
        } else {
            effective.clone()
        };
        launch.add_target(display, exe_role, "启动命令");
    }
    if exe_base == "env" {
        launch.add_target(executable, TargetRole::Executable, "env 包装器");
    }

    let first_non_option = |skip_with_value: &[&str]| -> Option<String> {
        let mut index = 0usize;
        while index < effective_args.len() {
            let arg = &effective_args[index];
            if skip_with_value
                .iter()
                .any(|flag| arg.eq_ignore_ascii_case(flag))
            {
                index += 2;
                continue;
            }
            let windows_short_flag = arg.starts_with('/') && arg.len() <= 3;
            if arg.starts_with('-') || windows_short_flag {
                index += 1;
                continue;
            }
            return Some(arg.clone());
        }
        None
    };

    let add_script = |launch: &mut LaunchSpec, path: &str, reason: &str| {
        if !path.trim().is_empty()
            && !path.starts_with("http://")
            && !path.starts_with("https://")
            && path != "-"
        {
            let path = path.rsplit(',').next().unwrap_or(path);
            let display = path_from_text(unquote(path), cwd_path)
                .to_string_lossy()
                .to_string();
            launch.add_target(display, TargetRole::Script, reason);
        }
    };

    match effective_base.as_str() {
        "rundll32" => {
            if let Some(first) = effective_args.first() {
                let dll = first.split(',').next().unwrap_or(first);
                let display = path_from_text(unquote(dll), cwd_path)
                    .to_string_lossy()
                    .to_string();
                launch.add_target(display, TargetRole::Module, "rundll32 加载的 DLL");
            }
        }
        "regsvr32" => {
            if let Some(dll) = first_non_option(&[]) {
                let display = path_from_text(unquote(&dll), cwd_path)
                    .to_string_lossy()
                    .to_string();
                launch.add_target(display, TargetRole::Module, "regsvr32 注册/加载的 DLL");
            }
        }
        "wscript" | "cscript" | "mshta" => {
            if let Some(script) = first_non_option(&[]) {
                add_script(&mut launch, &script, "脚本宿主动作");
            }
        }
        "powershell" | "pwsh" => {
            let mut index = 0usize;
            while index < effective_args.len() {
                let arg = effective_args[index].to_ascii_lowercase();
                if matches!(
                    arg.as_str(),
                    "-file" | "-f" | "/file" | "–file" | "-encodedcommand" | "-enc" | "-e" | "-ec"
                ) {
                    if index + 1 < effective_args.len() {
                        let value = &effective_args[index + 1];
                        if arg.contains("encoded") || arg == "-enc" || arg == "-e" || arg == "-ec" {
                            // The encoded payload is recorded by the task
                            // collector; it is never treated as a path.
                        } else {
                            add_script(&mut launch, value, "PowerShell -File 脚本");
                        }
                    }
                    break;
                }
                index += 1;
            }
        }
        "cmd" => {
            for (index, arg) in effective_args.iter().enumerate() {
                if arg.eq_ignore_ascii_case("/c") || arg.eq_ignore_ascii_case("/k") {
                    if let Some(value) = effective_args.get(index + 1) {
                        let first = split_command_line(value)
                            .into_iter()
                            .next()
                            .unwrap_or_default();
                        if is_script_name(&first) || first.contains('\\') || first.contains('/') {
                            add_script(&mut launch, &first, "cmd /c 启动的脚本或命令");
                        }
                    }
                    break;
                }
            }
        }
        "python" | "python3" | "python3.11" | "python3.12" | "node" | "perl" | "ruby" | "php"
        | "bash" | "sh" | "dash" | "zsh" => {
            if let Some(script) = first_non_option(&["-c", "-e", "-m"])
                && (is_script_name(&script) || script.contains('/') || script.contains('\\'))
            {
                add_script(&mut launch, &script, "解释器加载的脚本");
            }
        }
        _ => {}
    }
    launch
}

/// Parse a generic registry/cron command line into a launch description.
pub fn make_launch_from_line(command_line: &str, working_directory: Option<&str>) -> LaunchSpec {
    let trimmed = command_line.trim();
    if trimmed.is_empty() {
        return LaunchSpec::default();
    }
    // Windows commands are often stored as `"C:\Path With Space\app.exe" args`.
    // Without quotes the boundary is ambiguous; split_command_line chooses the
    // first whitespace boundary and the analysis result will naturally show a
    // missing target rather than pretending the whole string is a path.
    let tokens = split_command_line(trimmed);
    let executable = tokens.first().cloned().unwrap_or_default();
    let arguments = tokens.get(1..).unwrap_or(&[]).join(" ");
    make_launch(&executable, &arguments, working_directory, Some(trimmed))
}

pub fn base_command_name(path: &str) -> String {
    strip_exe(&basename(path)).to_string()
}

pub fn is_script_host(path: &str) -> bool {
    matches!(
        base_command_name(path).as_str(),
        "powershell"
            | "pwsh"
            | "wscript"
            | "cscript"
            | "mshta"
            | "cmd"
            | "bash"
            | "sh"
            | "python"
            | "python3"
            | "node"
            | "perl"
            | "ruby"
    )
}

pub fn has_encoded_powershell(command_line: &str, arguments: &[String]) -> bool {
    let lower = command_line.to_ascii_lowercase();
    let mentions_shell = lower.contains("powershell") || lower.contains("pwsh");
    if !mentions_shell {
        return false;
    }
    arguments.iter().any(|arg| {
        let value = arg.to_ascii_lowercase();
        value == "-enc"
            || value == "-e"
            || value == "-ec"
            || value == "-encodedcommand"
            || value.starts_with("-encodedcommand:")
            || value.starts_with("-enc:")
    }) || lower.contains("frombase64string")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_rundll32_module_argument() {
        let launch = make_launch(
            "rundll32.exe",
            r#""C:\Program Files\Demo\demo.dll",EntryPoint"#,
            None,
            None,
        );
        assert!(launch.targets.iter().any(|target| {
            target.role == TargetRole::Module && target.path == r"C:\Program Files\Demo\demo.dll"
        }));
    }

    #[test]
    fn finds_powershell_file_script() {
        let launch = make_launch(
            "powershell.exe",
            "-NoProfile -File C:\\Tasks\\sync.ps1",
            None,
            None,
        );
        assert!(launch.targets.iter().any(|target| {
            target.role == TargetRole::Script && target.path == r"C:\Tasks\sync.ps1"
        }));
    }

    #[test]
    fn detects_encoded_command_without_decoding_or_running_it() {
        assert!(has_encoded_powershell(
            "powershell -enc SQBFAFgA",
            &["-enc".into(), "SQBFAFgA".into()]
        ));
        assert!(!has_encoded_powershell(
            "python -c print(1)",
            &["-c".into(), "print(1)".into()]
        ));
    }
}
