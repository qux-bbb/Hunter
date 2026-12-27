use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::pe::{self, PeImports};
use crate::util::{contains_path, normalized_for_compare};

#[derive(Debug, Clone)]
pub struct PathObservation {
    pub display_path: String,
    pub exists: bool,
    pub is_dir: bool,
    pub canonical: Option<PathBuf>,
    pub hidden_reasons: Vec<String>,
    pub denied_reason: Option<String>,
    pub error: Option<String>,
    pub temp_root: Option<PathBuf>,
    /// The target resolves anywhere inside the Windows directory tree. DLL
    /// noise suppression uses this wider check; the `path.windows_dir`
    /// listing is stricter and only marks direct root executables.
    pub in_windows_dir: bool,
    pub dir_writable: Option<bool>,
    pub parent_writable: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureState {
    Valid,
    Unsigned,
    Invalid,
    Unknown,
}

impl SignatureState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Valid => "签名有效",
            Self::Unsigned => "未签名",
            Self::Invalid => "签名无效",
            Self::Unknown => "签名未知",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureInspection {
    pub state: SignatureState,
    /// Publisher display name from the signer certificate, when available.
    pub signer: Option<String>,
    /// SHA-256 of the leaf signing certificate, used to decide whether two
    /// valid signatures belong to the same signer.
    pub signer_cert_sha256: Option<String>,
}

pub fn normalized_signer_name(name: &str) -> String {
    name.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end_matches('.')
        .to_lowercase()
}

pub fn is_microsoft_publisher_name(name: &str) -> bool {
    matches!(
        normalized_signer_name(name).as_str(),
        "microsoft corporation"
            | "microsoft windows"
            | "microsoft windows publisher"
            | "microsoft windows software compatibility publisher"
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DllCandidate {
    pub name: String,
    pub path: String,
    pub signature: SignatureState,
    #[serde(default)]
    pub signer: Option<String>,
    #[serde(default)]
    pub signer_cert_sha256: Option<String>,
    pub imported: bool,
    pub watched: bool,
}

#[derive(Debug, Clone)]
pub struct PeObservation {
    pub imports: PeImports,
    pub candidates: Vec<DllCandidate>,
}

#[derive(Debug, Clone)]
pub enum PeInspection {
    NotPe,
    Parsed(PeObservation),
    Error(String),
}

#[derive(Debug, Clone, Default)]
pub struct EnvironmentInfo {
    pub temp_dirs: Vec<PathBuf>,
    pub windows_dir: Option<PathBuf>,
    pub env: Vec<(String, String)>,
    /// Extra files/directories whose hidden target files should be treated as
    /// ordinary packaging rather than a hidden-startup lead.
    pub hidden_exclusions: Vec<PathBuf>,
}

impl EnvironmentInfo {
    pub fn current() -> Self {
        let mut info = Self {
            temp_dirs: Vec::new(),
            windows_dir: None,
            env: std::env::vars().collect(),
            hidden_exclusions: Vec::new(),
        };
        if let Some(value) = std::env::var_os("TEMP") {
            info.temp_dirs.push(PathBuf::from(value));
        }
        if let Some(value) = std::env::var_os("TMP") {
            let path = PathBuf::from(value);
            if !info.temp_dirs.contains(&path) {
                info.temp_dirs.push(path);
            }
        }
        if cfg!(unix) {
            for value in ["/tmp", "/var/tmp"] {
                let path = PathBuf::from(value);
                if !info.temp_dirs.contains(&path) {
                    info.temp_dirs.push(path);
                }
            }
            if let Some(value) = std::env::var_os("XDG_RUNTIME_DIR") {
                let path = PathBuf::from(value);
                if !info.temp_dirs.contains(&path) {
                    info.temp_dirs.push(path);
                }
            }
        }
        if let Some(value) = std::env::var_os("SystemRoot") {
            info.windows_dir = Some(PathBuf::from(value));
        } else if let Some(value) = std::env::var_os("WINDIR") {
            info.windows_dir = Some(PathBuf::from(value));
        }
        info
    }
}

const LOGIN_PROFILE_DOTFILES: &[&str] = &[
    ".profile",
    ".bash_profile",
    ".bash_login",
    ".bashrc",
    ".zprofile",
    ".zshrc",
    ".zlogin",
    ".xprofile",
    ".xinitrc",
    ".xsession",
    ".xsessionrc",
];

/// Decide whether a physically hidden target file is exempt from the hidden
/// startup-file lead. Exclusion is path-based and applies only after the probe
/// has established that the target file itself is hidden; it never makes a
/// hidden directory a hidden-startup signal.
pub fn hidden_exclusion_reason(
    path: &Path,
    observation: &PathObservation,
    env: &EnvironmentInfo,
) -> Option<String> {
    if path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| LOGIN_PROFILE_DOTFILES.contains(&name))
    {
        return Some("用户登录环境点文件".into());
    }

    let mut exclusions: Vec<(PathBuf, String)> = env
        .hidden_exclusions
        .iter()
        .cloned()
        .map(|root| (root, "用户排除路径".to_string()))
        .collect();
    exclusions.extend(builtin_hidden_exclusions(env));

    let mut candidates = vec![path.to_path_buf()];
    if let Some(canonical) = &observation.canonical {
        candidates.push(canonical.clone());
    }
    for (root, label) in exclusions {
        let canonical_root = fs::canonicalize(&root).ok();
        let matched = candidates.iter().any(|candidate| {
            contains_path(candidate, &root)
                || canonical_root
                    .as_deref()
                    .is_some_and(|canonical_root| contains_path(candidate, canonical_root))
        });
        if matched {
            return Some(format!("{label}：{}", root.display()));
        }
    }
    None
}

#[cfg(windows)]
fn builtin_hidden_exclusions(env: &EnvironmentInfo) -> Vec<(PathBuf, String)> {
    let mut exclusions = Vec::new();
    if let Some(windows_dir) = &env.windows_dir {
        exclusions.push((windows_dir.join("WinSxS"), "Windows 组件存储".to_string()));
        exclusions.push((
            windows_dir
                .join("System32")
                .join("DriverStore")
                .join("FileRepository"),
            "Windows 驱动存储".to_string(),
        ));
    }
    for variable in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
        if let Some(directory) = env
            .env
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(variable))
            .map(|(_, value)| PathBuf::from(value))
        {
            exclusions.push((
                directory.join("WindowsApps"),
                "Microsoft Store 受保护应用目录".to_string(),
            ));
        }
    }
    exclusions
}

#[cfg(not(windows))]
fn builtin_hidden_exclusions(_env: &EnvironmentInfo) -> Vec<(PathBuf, String)> {
    Vec::new()
}

pub trait Probe: Send + Sync {
    fn observe_path(&self, path: &Path, env: &EnvironmentInfo) -> PathObservation;
    fn inspect_pe(&self, path: &Path, watch: &[String]) -> PeInspection;
    fn signature(&self, path: &Path) -> SignatureState;
    fn signature_inspection(&self, path: &Path) -> SignatureInspection {
        SignatureInspection {
            state: self.signature(path),
            signer: None,
            signer_cert_sha256: None,
        }
    }
}

pub fn normalize_watch_names(raw: &[String]) -> Vec<String> {
    let mut names: Vec<String> = raw
        .iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| {
            !name.is_empty()
                && !name.contains(['/', '\\', '*', '?'])
                && name.len() <= 200
                && !name.contains('\0')
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemProbe;

thread_local! {
    static SCAN_PE_CACHE: RefCell<HashMap<String, Result<Option<PeImports>, String>>> =
        RefCell::new(HashMap::new());
    static SCAN_SIGNATURE_CACHE: RefCell<HashMap<String, SignatureInspection>> =
        RefCell::new(HashMap::new());
    static SCAN_DIRECTORY_CACHE: RefCell<HashMap<String, Option<BTreeMap<String, PathBuf>>>> =
        RefCell::new(HashMap::new());
}

pub(crate) fn clear_scan_caches() {
    SCAN_PE_CACHE.with(|cache| cache.borrow_mut().clear());
    SCAN_SIGNATURE_CACHE.with(|cache| cache.borrow_mut().clear());
    SCAN_DIRECTORY_CACHE.with(|cache| cache.borrow_mut().clear());
}

fn cached_read_pe_imports(path: &Path) -> Result<Option<PeImports>, String> {
    let key = normalized_for_compare(path);
    if let Some(result) = SCAN_PE_CACHE.with(|cache| cache.borrow().get(&key).cloned()) {
        return result;
    }
    let result = pe::read_pe_imports(path);
    SCAN_PE_CACHE.with(|cache| {
        cache.borrow_mut().insert(key, result.clone());
    });
    result
}

fn cached_directory_files(parent: &Path) -> Option<BTreeMap<String, PathBuf>> {
    let key = normalized_for_compare(parent);
    if let Some(cached) = SCAN_DIRECTORY_CACHE.with(|cache| cache.borrow().get(&key).cloned()) {
        return cached;
    }
    let files = fs::read_dir(parent).ok().map(|entries| {
        let mut files = BTreeMap::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if fs::metadata(&path).is_ok_and(|metadata| metadata.is_file()) {
                files.insert(
                    entry.file_name().to_string_lossy().to_ascii_lowercase(),
                    path,
                );
            }
        }
        files
    });
    SCAN_DIRECTORY_CACHE.with(|cache| {
        cache.borrow_mut().insert(key, files.clone());
    });
    files
}

impl Probe for SystemProbe {
    fn observe_path(&self, path: &Path, env: &EnvironmentInfo) -> PathObservation {
        let raw_text = path.to_string_lossy().to_string();
        let mut observation = PathObservation {
            display_path: raw_text,
            exists: false,
            is_dir: false,
            canonical: None,
            hidden_reasons: Vec::new(),
            denied_reason: None,
            error: None,
            temp_root: None,
            in_windows_dir: false,
            dir_writable: None,
            parent_writable: None,
        };
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                observation.exists = true;
                observation.is_dir = metadata.is_dir();
                observation.canonical = fs::canonicalize(path).ok();

                // A directory listing is the least invasive way to discover
                // actual read permission on Windows and Unix alike.
                let listing_target = if metadata.is_dir() {
                    Some(path)
                } else {
                    path.parent()
                };
                if let Some(directory) = listing_target
                    && let Err(error) = fs::read_dir(directory)
                    && error.kind() == ErrorKind::PermissionDenied
                {
                    observation.denied_reason =
                        Some(format!("无法列举目录 {}：{error}", directory.display()));
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                // A missing leaf can still have an unreadable ancestor.
                if let Some(parent) = path.parent()
                    && let Err(parent_error) = fs::metadata(parent)
                    && parent_error.kind() == ErrorKind::PermissionDenied
                {
                    observation.denied_reason =
                        Some(format!("祖先目录 {} 拒绝访问", parent.display()));
                }
            }
            Err(error) if error.kind() == ErrorKind::PermissionDenied => {
                observation.denied_reason = Some(format!("拒绝访问：{error}"));
            }
            Err(error) => {
                observation.error = Some(error.to_string());
            }
        }

        // Only the startup target itself is evidence for a hidden item.
        // Ancestor directories frequently carry platform default attributes
        // (Windows AppData, ProgramData, WindowsApps; Unix ~/.config, ~/.local).
        // Treating those containers as suspicious produces false positives
        // without proving that the startup item itself is hidden.
        for (depth, ancestor) in path.ancestors().enumerate() {
            if depth != 0 || ancestor.as_os_str().is_empty() || ancestor.parent().is_none() {
                continue;
            }
            #[cfg(unix)]
            if ancestor
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with('.') && name != "." && name != "..")
            {
                observation
                    .hidden_reasons
                    .push(format!("点前缀：{}", ancestor.display()));
            }
            #[cfg(windows)]
            {
                if let Ok(metadata) = fs::symlink_metadata(ancestor) {
                    use std::os::windows::fs::MetadataExt;
                    let attributes = metadata.file_attributes();
                    if attributes & 0x2 != 0 {
                        observation
                            .hidden_reasons
                            .push(format!("隐藏属性：{}", ancestor.display()));
                    }
                    if attributes & 0x4 != 0 {
                        observation
                            .hidden_reasons
                            .push(format!("系统属性：{}", ancestor.display()));
                    }
                }
            }
        }
        observation.hidden_reasons.sort();
        observation.hidden_reasons.dedup();

        let compare_path = observation.canonical.as_deref().unwrap_or(path);
        observation.temp_root = env
            .temp_dirs
            .iter()
            .find(|root| {
                contains_path(path, root)
                    || observation
                        .canonical
                        .as_deref()
                        .is_some_and(|canonical| contains_path(canonical, root))
            })
            .cloned();
        observation.in_windows_dir = env
            .windows_dir
            .as_deref()
            .is_some_and(|root| contains_path(compare_path, root))
            || env
                .windows_dir
                .as_deref()
                .is_some_and(|root| contains_path(path, root));
        observation.dir_writable = dir_writable_by_current_user(path);
        if let Some(parent) = path.parent() {
            observation.parent_writable = dir_writable_by_current_user(parent);
        }
        observation
    }

    fn inspect_pe(&self, path: &Path, watch: &[String]) -> PeInspection {
        let parsed = match cached_read_pe_imports(path) {
            Ok(Some(value)) => value,
            Ok(None) => return PeInspection::NotPe,
            Err(message) => return PeInspection::Error(message),
        };
        let imported = parsed.all_unique();
        let watch = normalize_watch_names(watch);
        let mut candidates = Vec::new();
        let Some(parent) = path.parent() else {
            return PeInspection::Parsed(PeObservation {
                imports: parsed,
                candidates,
            });
        };
        let Some(sibling_files) = cached_directory_files(parent) else {
            return PeInspection::Parsed(PeObservation {
                imports: parsed,
                candidates,
            });
        };
        let mut selected: BTreeMap<String, (PathBuf, bool, bool)> = BTreeMap::new();
        for name in &watch {
            if let Some(file) = sibling_files.get(name)
                && file.as_path() != path
            {
                selected.insert(name.clone(), (file.clone(), false, true));
            }
        }
        for name in &imported {
            if name.ends_with(".dll")
                && let Some(file) = sibling_files.get(name)
                && file.as_path() != path
            {
                let entry = selected
                    .entry(name.clone())
                    .or_insert_with(|| (file.clone(), false, false));
                entry.1 = true;
            }
        }
        for (name, (file, is_imported, is_watched)) in selected {
            // Only report a file as a DLL candidate when it has a PE shape.
            let is_dll = fs::metadata(&file)
                .map(|meta| meta.len() <= 128 * 1024 * 1024)
                .unwrap_or(false)
                && cached_read_pe_imports(&file).ok().flatten().is_some();
            if !is_dll {
                continue;
            }
            let signature = self.signature_inspection(&file);
            candidates.push(DllCandidate {
                name,
                path: file.to_string_lossy().to_string(),
                signature: signature.state,
                signer: signature.signer,
                signer_cert_sha256: signature.signer_cert_sha256,
                imported: is_imported,
                watched: is_watched,
            });
        }
        PeInspection::Parsed(PeObservation {
            imports: parsed,
            candidates,
        })
    }

    fn signature(&self, path: &Path) -> SignatureState {
        signature_inspection_of(path).state
    }

    fn signature_inspection(&self, path: &Path) -> SignatureInspection {
        signature_inspection_of(path)
    }
}

#[cfg(not(windows))]
fn signature_inspection_of(_path: &Path) -> SignatureInspection {
    // Authenticode is a Windows trust format. Unix startup entries are not
    // assigned a validity verdict on this platform.
    SignatureInspection {
        state: SignatureState::Unknown,
        signer: None,
        signer_cert_sha256: None,
    }
}

#[cfg(windows)]
fn signature_inspection_of(path: &Path) -> SignatureInspection {
    let key = normalized_for_compare(path);
    if let Some(signature) = SCAN_SIGNATURE_CACHE.with(|cache| cache.borrow().get(&key).cloned()) {
        return signature;
    }
    let signature = crate::winverify::verify_offline_with_signer(path);
    SCAN_SIGNATURE_CACHE.with(|cache| {
        cache.borrow_mut().insert(key, signature.clone());
    });
    signature
}

#[cfg(unix)]
fn dir_writable_by_current_user(path: &Path) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;

    let metadata = fs::metadata(path).ok()?;
    if !metadata.is_dir() {
        return Some(false);
    }
    let mode = metadata.mode();
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    if uid == 0 {
        return Some(true);
    }
    if metadata.uid() == uid {
        return Some(mode & 0o200 != 0);
    }
    let mut groups = vec![gid];
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count > 0 {
        let mut buffer = vec![0 as libc::gid_t; count as usize];
        let read = unsafe { libc::getgroups(count, buffer.as_mut_ptr()) };
        if read > 0 {
            groups.extend_from_slice(&buffer[..read as usize]);
        }
    }
    if groups.contains(&metadata.gid()) {
        return Some(mode & 0o020 != 0);
    }
    Some(mode & 0o002 != 0)
}

#[cfg(not(unix))]
fn dir_writable_by_current_user(_path: &Path) -> Option<bool> {
    // Determining effective Windows ACL access without touching the directory
    // requires a separate token/AccessCheck implementation. "Unknown" is
    // preferable to a write probe or a misleading readonly-bit guess.
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watch_names_are_basenames_only() {
        let names = normalize_watch_names(&[
            "Version.dll".into(),
            "../bad.dll".into(),
            "x*.dll".into(),
            "version.dll".into(),
        ]);
        assert_eq!(names, ["version.dll"]);
    }
}
