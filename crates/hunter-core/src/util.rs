use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Remove terminal control characters from untrusted system strings while
/// keeping newlines and tabs meaningful for multi-line output.
pub fn sanitize_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\x1b' => out.push_str("\\x1b"),
            '\u{9b}' => out.push_str("\\u{9b}"),
            '\n' | '\t' => out.push(ch),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Expand only `%NAME%` placeholders from the supplied environment map.
/// Unknown placeholders are preserved. No command or shell is involved.
pub fn expand_percent_env(input: &str, env: &[(String, String)]) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && let Some(rel_end) = input[index + 1..].find('%')
        {
            let end = index + 1 + rel_end;
            let name = &input[index + 1..end];
            if !name.is_empty()
                && let Some((_, value)) = env.iter().find(|(key, _)| key.eq_ignore_ascii_case(name))
            {
                out.push_str(value);
                index = end + 1;
                continue;
            }
        }
        let ch = input[index..].chars().next().unwrap_or('\0');
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

/// Split a command line without invoking a shell. This intentionally supports
/// a predictable subset (quotes and backslash escapes); callers retain the
/// original text and parser ambiguity is reported by analysis.
pub fn split_command_line(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut had_token = false;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else if ch == '\\' && q == '"' && chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else {
                    current.push(ch);
                }
            }
            None => match ch {
                '"' | '\'' => {
                    quote = Some(ch);
                    had_token = true;
                }
                c if c.is_whitespace() => {
                    if had_token {
                        tokens.push(std::mem::take(&mut current));
                        had_token = false;
                    }
                }
                '\\' => {
                    // Keep Windows path separators. Only consume the next
                    // character when it is an escape outside quotes.
                    if let Some(&next) = chars.peek() {
                        if next == ' ' || next == '"' || next == '\'' {
                            chars.next();
                            current.push(next);
                        } else {
                            current.push('\\');
                        }
                    } else {
                        current.push('\\');
                    }
                    had_token = true;
                }
                c => {
                    current.push(c);
                    had_token = true;
                }
            },
        }
    }
    if had_token || !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Convert a textual path into a filesystem path. On Unix this reads the exact
/// text; no shell expansion is performed.
pub fn path_from_text(text: &str, cwd: Option<&Path>) -> PathBuf {
    let path = PathBuf::from(text);
    if path.is_absolute() {
        path
    } else if let Some(base) = cwd {
        base.join(path)
    } else {
        path
    }
}

pub fn normalized_for_compare(path: &Path) -> String {
    let text = path.to_string_lossy().replace('\\', "/");
    #[cfg(windows)]
    {
        let mut normalized = text.to_lowercase();
        while normalized.len() > 3 && normalized.ends_with('/') {
            normalized.pop();
        }
        normalized
    }
    #[cfg(not(windows))]
    {
        let mut normalized = text;
        while normalized.len() > 1 && normalized.ends_with('/') {
            normalized.pop();
        }
        normalized
    }
}

pub fn contains_path(candidate: &Path, root: &Path) -> bool {
    let candidate = normalized_for_compare(candidate);
    let mut root = normalized_for_compare(root);
    if root.is_empty() {
        return false;
    }
    if root != "/" {
        root = root.trim_end_matches('/').to_string();
    }
    if candidate == root {
        return true;
    }
    let prefix = if root.ends_with('/') {
        root
    } else {
        format!("{root}/")
    };
    candidate.starts_with(&prefix)
}

/// True only when `candidate` is an immediate child of `root`.
///
/// Unlike [`contains_path`], this deliberately does not match deeper paths:
/// `C:\Windows\System32\app.exe` is not directly inside `C:\Windows`.
pub fn is_direct_child_of(candidate: &Path, root: &Path) -> bool {
    let candidate = normalized_for_compare(candidate);
    let root = normalized_for_compare(root);
    if root.is_empty() {
        return false;
    }
    Path::new(&candidate)
        .parent()
        .is_some_and(|parent| normalized_for_compare(parent) == root)
}

/// Strip common command-line quoting from a path token.
pub fn unquote(token: &str) -> &str {
    let token = token.trim();
    if token.len() >= 2
        && ((token.starts_with('"') && token.ends_with('"'))
            || (token.starts_with('\'') && token.ends_with('\'')))
    {
        &token[1..token.len() - 1]
    } else {
        token
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_terminal_escapes() {
        let clean = sanitize_text("ok\x1b[31mred\x07");
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\x07'));
        assert!(clean.contains("\\x1b[31m"));
    }

    #[test]
    fn expands_only_known_percent_variables() {
        let env = vec![("SystemRoot".into(), r"C:\Windows".into())];
        assert_eq!(
            expand_percent_env(r"%SystemRoot%\System32\x.exe", &env),
            r"C:\Windows\System32\x.exe"
        );
        assert_eq!(
            expand_percent_env(r"%UNKNOWN%\x.exe", &env),
            r"%UNKNOWN%\x.exe"
        );
    }

    #[test]
    fn direct_child_check_does_not_include_descendants_or_name_prefixes() {
        assert!(is_direct_child_of(
            Path::new("/Windows/app.exe"),
            Path::new("/Windows")
        ));
        assert!(!is_direct_child_of(
            Path::new("/Windows/System32/app.exe"),
            Path::new("/Windows")
        ));
        assert!(!is_direct_child_of(
            Path::new("/Windows2/app.exe"),
            Path::new("/Windows")
        ));
        assert!(!is_direct_child_of(
            Path::new("/Windows"),
            Path::new("/Windows")
        ));
    }

    #[cfg(windows)]
    #[test]
    fn direct_child_check_handles_windows_separators_case_and_trailing_slash() {
        assert!(is_direct_child_of(
            Path::new(r"C:\WINDOWS\App.EXE"),
            Path::new(r"c:\windows")
        ));
        assert!(!is_direct_child_of(
            Path::new(r"C:\Windows\System32\app.exe"),
            Path::new(r"C:\Windows")
        ));
        assert!(is_direct_child_of(
            Path::new(r"C:\Windows\app.exe"),
            Path::new(r"C:\Windows\")
        ));
    }

    #[test]
    fn preserves_windows_backslashes_in_command_lines() {
        let parts = split_command_line(r#""C:\Program Files\App\app.exe" --flag "a b""#);
        assert_eq!(parts[0], r"C:\Program Files\App\app.exe");
        assert_eq!(parts[2], "a b");
    }

    #[test]
    fn path_containment_is_component_aware() {
        assert!(contains_path(Path::new("/tmp/a"), Path::new("/tmp")));
        assert!(!contains_path(Path::new("/tmpfoo/a"), Path::new("/tmp")));
    }
}
