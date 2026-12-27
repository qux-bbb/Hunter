use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use hunter_core::collectors::command::make_launch;
use hunter_core::collectors::linux::{LinuxRoots, collect_linux};
use hunter_core::model::{
    CollectedEntry, Collection, EntryFact, LaunchSpec, Scope, SourceKind, StartupEntry, TargetRole,
};
use hunter_core::pe::PeImports;
#[cfg(windows)]
use hunter_core::probe::hidden_exclusion_reason;
use hunter_core::probe::{
    DllCandidate, EnvironmentInfo, PathObservation, PeInspection, PeObservation, Probe,
    SignatureInspection, SignatureState, SystemProbe,
};
use hunter_core::{Severity, scan_with};

struct FakeProbe {
    observations: HashMap<String, PathObservation>,
    pe: HashMap<String, PeObservation>,
}

struct CountingProbe {
    observations: AtomicU64,
    pe_inspections: AtomicU64,
    signatures: AtomicU64,
}

impl Default for CountingProbe {
    fn default() -> Self {
        Self {
            observations: AtomicU64::new(0),
            pe_inspections: AtomicU64::new(0),
            signatures: AtomicU64::new(0),
        }
    }
}

impl Probe for CountingProbe {
    fn observe_path(&self, path: &Path, _env: &EnvironmentInfo) -> PathObservation {
        self.observations.fetch_add(1, Ordering::SeqCst);
        path_observation(&path.to_string_lossy())
    }

    fn inspect_pe(&self, _path: &Path, _watch: &[String]) -> PeInspection {
        self.pe_inspections.fetch_add(1, Ordering::SeqCst);
        PeInspection::Parsed(PeObservation {
            imports: PeImports::default(),
            candidates: vec![],
        })
    }

    fn signature(&self, _path: &Path) -> SignatureState {
        self.signatures.fetch_add(1, Ordering::SeqCst);
        SignatureState::Valid
    }

    fn signature_inspection(&self, _path: &Path) -> SignatureInspection {
        self.signatures.fetch_add(1, Ordering::SeqCst);
        SignatureInspection {
            state: SignatureState::Valid,
            signer: Some("Microsoft Corporation".into()),
            signer_cert_sha256: Some("a".repeat(64)),
        }
    }
}

struct WatchProbe {
    candidate: &'static str,
    imported: bool,
    must_see_in_watch: &'static str,
    candidate_signature: SignatureState,
    exe_signature: SignatureState,
    candidate_signer: Option<&'static str>,
    candidate_cert_sha256: Option<&'static str>,
    exe_signer: Option<&'static str>,
    exe_cert_sha256: Option<&'static str>,
}

#[derive(Clone, Copy, Default)]
struct WatchSigners {
    candidate_signer: Option<&'static str>,
    candidate_cert_sha256: Option<&'static str>,
    exe_signer: Option<&'static str>,
    exe_cert_sha256: Option<&'static str>,
}

struct RootExecutableProbe {
    signature: SignatureInspection,
}

impl Probe for RootExecutableProbe {
    fn observe_path(&self, path: &Path, _env: &EnvironmentInfo) -> PathObservation {
        path_observation(&path.to_string_lossy())
    }

    fn inspect_pe(&self, _path: &Path, _watch: &[String]) -> PeInspection {
        PeInspection::Parsed(PeObservation {
            imports: PeImports::default(),
            candidates: vec![],
        })
    }

    fn signature(&self, _path: &Path) -> SignatureState {
        self.signature.state
    }

    fn signature_inspection(&self, _path: &Path) -> SignatureInspection {
        self.signature.clone()
    }
}

impl Probe for WatchProbe {
    fn observe_path(&self, path: &Path, _env: &EnvironmentInfo) -> PathObservation {
        path_observation(&path.to_string_lossy())
    }

    fn inspect_pe(&self, _path: &Path, watch: &[String]) -> PeInspection {
        assert!(
            watch.iter().any(|name| name == self.must_see_in_watch),
            "expected {} in normalized watch list {watch:?}",
            self.must_see_in_watch
        );
        PeInspection::Parsed(PeObservation {
            imports: PeImports {
                imports: if self.imported {
                    vec![self.candidate.into()]
                } else {
                    vec![]
                },
                delay_imports: vec![],
            },
            candidates: vec![DllCandidate {
                name: self.candidate.into(),
                path: format!(r"C:\Apps\{}", self.candidate),
                signature: self.candidate_signature,
                signer: self.candidate_signer.map(str::to_string),
                signer_cert_sha256: self.candidate_cert_sha256.map(str::to_string),
                imported: self.imported,
                watched: watch.iter().any(|name| name == self.candidate),
            }],
        })
    }

    fn signature(&self, _path: &Path) -> SignatureState {
        self.exe_signature
    }

    fn signature_inspection(&self, path: &Path) -> SignatureInspection {
        if path.to_string_lossy().ends_with(self.candidate) {
            SignatureInspection {
                state: self.candidate_signature,
                signer: self.candidate_signer.map(str::to_string),
                signer_cert_sha256: self.candidate_cert_sha256.map(str::to_string),
            }
        } else {
            SignatureInspection {
                state: self.exe_signature,
                signer: self.exe_signer.map(str::to_string),
                signer_cert_sha256: self.exe_cert_sha256.map(str::to_string),
            }
        }
    }
}

impl Probe for FakeProbe {
    fn observe_path(&self, path: &Path, _env: &EnvironmentInfo) -> PathObservation {
        self.observations
            .get(&path.to_string_lossy().to_string())
            .cloned()
            .unwrap_or_else(|| missing(path))
    }

    fn inspect_pe(&self, path: &Path, _watch: &[String]) -> PeInspection {
        self.pe
            .get(&path.to_string_lossy().to_string())
            .cloned()
            .map(PeInspection::Parsed)
            .unwrap_or(PeInspection::NotPe)
    }

    fn signature(&self, path: &Path) -> SignatureState {
        let key = path.to_string_lossy().to_string();
        if key.contains("unsigned") {
            SignatureState::Invalid
        } else if key.contains("signed") {
            SignatureState::Valid
        } else {
            SignatureState::Unknown
        }
    }

    fn signature_inspection(&self, path: &Path) -> SignatureInspection {
        let state = self.signature(path);
        let signer = path
            .to_string_lossy()
            .contains("microsoft-signed")
            .then(|| "Microsoft Corporation".to_string());
        SignatureInspection {
            state,
            signer,
            signer_cert_sha256: None,
        }
    }
}

fn missing(path: &Path) -> PathObservation {
    PathObservation {
        display_path: path.to_string_lossy().to_string(),
        exists: false,
        is_dir: false,
        canonical: None,
        hidden_reasons: vec![],
        denied_reason: None,
        error: None,
        temp_root: None,
        in_windows_dir: false,
        dir_writable: None,
        parent_writable: None,
    }
}

fn entry(
    source: SourceKind,
    name: &str,
    command: &str,
    targets: Vec<hunter_core::LaunchTarget>,
) -> StartupEntry {
    let mut launch = LaunchSpec {
        command_line: command.into(),
        executable: targets
            .iter()
            .find(|target| target.role == TargetRole::Executable)
            .map(|target| target.path.clone()),
        arguments: vec![],
        working_directory: None,
        targets,
    };
    if launch.executable.is_none() {
        launch.executable = Some(command.into());
    }
    StartupEntry {
        id: String::new(),
        source,
        scope: Scope::System,
        name: name.into(),
        description: String::new(),
        origin: format!("fixture:{name}"),
        enabled: true,
        launch,
        metadata: Default::default(),
    }
}

fn target(path: &str, role: TargetRole) -> hunter_core::LaunchTarget {
    hunter_core::LaunchTarget {
        path: path.into(),
        role,
        reason: "fixture".into(),
    }
}

fn path_observation(path: &str) -> PathObservation {
    PathObservation {
        display_path: path.into(),
        exists: true,
        is_dir: false,
        canonical: Some(PathBuf::from(path)),
        hidden_reasons: vec![],
        denied_reason: None,
        error: None,
        temp_root: None,
        in_windows_dir: false,
        dir_writable: None,
        parent_writable: None,
    }
}

fn build_fake_report() -> hunter_core::ScanReport {
    let temp = r"C:\Temp\hidden-tool.exe";
    let signed = r"C:\Apps\signed-app.exe";
    let denied = r"C:\Locked\entry.exe";
    let missing_path = r"C:\Missing\gone.exe";
    let system_path = r"C:\Windows\runtime-host.exe";
    let builtin_target = r"C:\Windows\System32\microsoft-signed-maintenance.exe";

    let mut temp_obs = path_observation(temp);
    temp_obs.hidden_reasons = vec!["隐藏属性：hidden-tool.exe".into()];
    temp_obs.temp_root = Some(PathBuf::from(r"C:\Temp"));
    let mut signed_obs = path_observation(signed);
    signed_obs.parent_writable = Some(true);
    let mut denied_obs = path_observation(denied);
    denied_obs.denied_reason = Some("拒绝访问".into());
    let mut system_obs = path_observation(system_path);
    system_obs.in_windows_dir = true;

    let observations = HashMap::from([
        (temp.into(), temp_obs),
        (signed.into(), signed_obs),
        (denied.into(), denied_obs),
        (missing_path.into(), missing(Path::new(missing_path))),
        (system_path.into(), system_obs),
        (builtin_target.into(), path_observation(builtin_target)),
    ]);
    let pe = HashMap::from([
        (
            signed.to_string(),
            PeObservation {
                imports: PeImports {
                    imports: vec!["VERSION.dll".into()],
                    delay_imports: vec![],
                },
                candidates: vec![DllCandidate {
                    name: "version.dll".into(),
                    path: r"C:\Apps\version.dll".into(),
                    signature: SignatureState::Invalid,
                    signer: None,
                    signer_cert_sha256: None,
                    imported: true,
                    watched: false,
                }],
            },
        ),
        (
            builtin_target.to_string(),
            PeObservation {
                imports: PeImports::default(),
                candidates: vec![],
            },
        ),
    ]);
    let probe = FakeProbe { observations, pe };
    let env = EnvironmentInfo {
        temp_dirs: vec![PathBuf::from(r"C:\Temp")],
        windows_dir: Some(PathBuf::from(r"C:\Windows")),
        env: vec![],
        hidden_exclusions: vec![],
    };

    let task = CollectedEntry::new(entry(
        SourceKind::ScheduledTask,
        r"\Vendor\Updater",
        r"powershell.exe -NoProfile -EncodedCommand SQBFAFgA",
        vec![target(r"C:\Temp\hidden-tool.exe", TargetRole::Executable)],
    ))
    .with_fact(EntryFact::new("task.hidden", "Hidden=true", "fixture"))
    .with_fact(EntryFact::new(
        "task.high_privilege",
        "HighestAvailable",
        "fixture",
    ))
    .with_fact(EntryFact::new(
        "task.encoded_command",
        "encoded command preview",
        "fixture",
    ))
    .with_fact(EntryFact::new(
        "task.action_script_host",
        "powershell",
        "fixture",
    ));
    let mut builtin_entry = entry(
        SourceKind::ScheduledTask,
        r"\Microsoft\Windows\Maintenance\Demo",
        builtin_target,
        vec![target(builtin_target, TargetRole::Executable)],
    );
    builtin_entry
        .metadata
        .insert("task.source".into(), "schtasks".into());
    builtin_entry
        .metadata
        .insert("task.com_handlers".into(), "0".into());
    let builtin = CollectedEntry::new(builtin_entry)
        .with_fact(EntryFact::new("task.hidden", "Hidden=true", "fixture"))
        .with_fact(EntryFact::new(
            "task.high_privilege",
            "HighestAvailable",
            "fixture",
        ));

    let collection = Collection {
        entries: vec![
            CollectedEntry::new(entry(
                SourceKind::RegistryRun,
                "HiddenTemp",
                temp,
                vec![target(temp, TargetRole::Executable)],
            )),
            CollectedEntry::new(entry(
                SourceKind::Service,
                "SignedApp",
                signed,
                vec![
                    target(signed, TargetRole::Executable),
                    target(r"C:\Apps\version.dll", TargetRole::Module),
                ],
            )),
            CollectedEntry::new(entry(
                SourceKind::RegistryRun,
                "Denied",
                denied,
                vec![target(denied, TargetRole::Executable)],
            )),
            CollectedEntry::new(entry(
                SourceKind::RegistryRun,
                "Missing",
                missing_path,
                vec![target(missing_path, TargetRole::Executable)],
            )),
            CollectedEntry::new(entry(
                SourceKind::Service,
                "WindowsBinary",
                system_path,
                vec![target(system_path, TargetRole::Executable)],
            )),
            task,
            builtin,
        ],
        coverage: vec![],
    };
    scan_with(collection, &env, &probe, &[], "fixture", 1_700_000_000)
}

fn scan_watch_probe(
    candidate: &'static str,
    imported: bool,
    must_see_in_watch: &'static str,
    user_watch: &[String],
) -> hunter_core::ScanReport {
    scan_watch_probe_with(
        candidate,
        imported,
        must_see_in_watch,
        user_watch,
        SignatureState::Unsigned,
        SignatureState::Unknown,
        WatchSigners::default(),
    )
}

fn scan_watch_probe_with(
    candidate: &'static str,
    imported: bool,
    must_see_in_watch: &'static str,
    user_watch: &[String],
    candidate_signature: SignatureState,
    exe_signature: SignatureState,
    signers: WatchSigners,
) -> hunter_core::ScanReport {
    let target_path = r"C:\Apps\Updater.exe";
    let entry = entry(
        SourceKind::RegistryRun,
        "WatchFixture",
        target_path,
        vec![target(target_path, TargetRole::Executable)],
    );
    let collection = Collection {
        entries: vec![CollectedEntry::new(entry)],
        coverage: vec![],
    };
    let probe = WatchProbe {
        candidate,
        imported,
        must_see_in_watch,
        candidate_signature,
        exe_signature,
        candidate_signer: signers.candidate_signer,
        candidate_cert_sha256: signers.candidate_cert_sha256,
        exe_signer: signers.exe_signer,
        exe_cert_sha256: signers.exe_cert_sha256,
    };
    scan_with(
        collection,
        &EnvironmentInfo::default(),
        &probe,
        user_watch,
        "fixture",
        1_700_000_000,
    )
}

#[test]
fn six_anomaly_categories_produce_traceable_leads_without_flagging_missing_or_builtin_tasks() {
    let report = build_fake_report();
    let by_rule = |rule: &str| {
        report
            .findings
            .iter()
            .filter(|finding| finding.rule_id == rule)
            .collect::<Vec<_>>()
    };
    assert!(
        by_rule("HUNTER-TEMP-002")
            .iter()
            .any(|finding| finding.severity == Severity::High)
    );
    assert!(!by_rule("HUNTER-HIDDEN-001").is_empty());
    assert!(by_rule("HUNTER-ACCESS-001").len() == 1);
    let dll = by_rule("HUNTER-DLL-001");
    assert_eq!(dll.len(), 1);
    assert_eq!(dll[0].severity, Severity::High);
    let tasks = by_rule("HUNTER-TASK-001");
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].severity, Severity::High);
    let builtin_name = r"\Microsoft\Windows\Maintenance\Demo";
    let builtin_entry = report
        .entries
        .iter()
        .find(|entry| entry.name == builtin_name)
        .unwrap();
    assert!(report.findings_for(&builtin_entry.id).next().is_none());
    assert!(
        !by_rule("HUNTER-TASK-002")
            .iter()
            .any(|finding| finding.summary.contains("Maintenance"))
    );

    let missing_entry = report
        .entries
        .iter()
        .find(|entry| entry.name == "Missing")
        .unwrap();
    assert!(report.findings_for(&missing_entry.id).next().is_none());
    let windows_entry = report
        .entries
        .iter()
        .find(|entry| entry.name == "WindowsBinary")
        .unwrap();
    assert!(report.entry_flag(&windows_entry.id, "path.windows_dir"));
    assert_eq!(report.summary.windows_dir_entries, 1);
    for finding in &report.findings {
        assert!(!finding.fact_ids.is_empty());
        assert!(!finding.entry_ids.is_empty());
        for fact_id in &finding.fact_ids {
            assert!(report.facts.iter().any(|fact| &fact.id == fact_id));
        }
    }
}

#[test]
fn windows_directory_listing_only_has_existing_executables_directly_in_the_root() {
    let root_exe = r"C:\Windows\direct-tool.exe";
    let subdir_exe = r"C:\Windows\System32\subdir-tool.exe";
    let root_script = r"C:\Windows\direct-tool.ps1";
    let root_module = r"C:\Windows\direct-tool.dll";
    let root_directory = r"C:\Windows\Folder.exe";
    let root_missing = r"C:\Windows\missing-tool.exe";
    let root_link = r"C:\Windows\linked-tool.exe";

    let observations = HashMap::from([
        (root_exe.into(), path_observation(root_exe)),
        (subdir_exe.into(), path_observation(subdir_exe)),
        (root_script.into(), path_observation(root_script)),
        (root_module.into(), path_observation(root_module)),
        (
            root_link.into(),
            PathObservation {
                canonical: Some(PathBuf::from(r"C:\Temp\linked-tool.exe")),
                ..path_observation(root_link)
            },
        ),
        (
            root_directory.into(),
            PathObservation {
                is_dir: true,
                ..path_observation(root_directory)
            },
        ),
        (root_missing.into(), missing(Path::new(root_missing))),
    ]);
    let probe = FakeProbe {
        observations,
        pe: HashMap::new(),
    };
    let env = EnvironmentInfo {
        temp_dirs: vec![],
        windows_dir: Some(PathBuf::from(r"C:\Windows")),
        env: vec![],
        hidden_exclusions: vec![],
    };
    let cases = [
        ("RootExe", root_exe, TargetRole::Executable),
        ("SubdirExe", subdir_exe, TargetRole::Executable),
        ("RootScript", root_script, TargetRole::Script),
        ("RootModule", root_module, TargetRole::Module),
        ("RootDirectory", root_directory, TargetRole::Executable),
        ("RootMissing", root_missing, TargetRole::Executable),
        ("RootLink", root_link, TargetRole::Executable),
    ];
    let entries: Vec<_> = cases
        .iter()
        .map(|(name, path, role)| {
            CollectedEntry::new(entry(
                SourceKind::RegistryRun,
                name,
                path,
                vec![target(path, *role)],
            ))
        })
        .collect();
    let report = scan_with(
        Collection {
            entries,
            coverage: vec![],
        },
        &env,
        &probe,
        &[],
        "fixture",
        1_700_000_000,
    );
    let flagged: Vec<_> = report
        .entries
        .iter()
        .filter(|entry| report.entry_flag(&entry.id, "path.windows_dir"))
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(flagged, ["RootExe", "RootLink"]);
    assert_eq!(report.summary.windows_dir_entries, 2);
    let subdir = report
        .entries
        .iter()
        .find(|entry| entry.name == "SubdirExe")
        .expect("subdirectory executable entry");
    assert!(
        !report.entry_flag(&subdir.id, "path.windows_dir"),
        "System32 and deeper descendants must not be treated as the Windows root directory"
    );
}

fn scan_windows_root_executable(signature: SignatureInspection) -> hunter_core::ScanReport {
    let path = r"C:\Windows\app.exe";
    let entry = entry(
        SourceKind::RegistryRun,
        "RootApp",
        path,
        vec![target(path, TargetRole::Executable)],
    );
    scan_with(
        Collection {
            entries: vec![CollectedEntry::new(entry)],
            coverage: vec![],
        },
        &EnvironmentInfo {
            temp_dirs: vec![],
            windows_dir: Some(PathBuf::from(r"C:\Windows")),
            env: vec![],
            hidden_exclusions: vec![],
        },
        &RootExecutableProbe { signature },
        &[],
        "fixture",
        1_700_000_000,
    )
}

#[test]
fn microsoft_signed_windows_root_executables_are_system_baseline() {
    for signer in [
        "Microsoft Corporation",
        "Microsoft Windows",
        "MICROSOFT WINDOWS PUBLISHER.",
    ] {
        let report = scan_windows_root_executable(SignatureInspection {
            state: SignatureState::Valid,
            signer: Some(signer.into()),
            signer_cert_sha256: Some("a".repeat(64)),
        });
        assert!(
            !report
                .facts
                .iter()
                .any(|fact| fact.kind == "path.windows_dir"),
            "Microsoft-signed Windows root executable should be baseline: {signer}"
        );
        assert_eq!(report.summary.windows_dir_entries, 0);
        assert!(report.facts.iter().any(|fact| fact.kind == "pe.signature"));
    }

    for (state, signer, label) in [
        (SignatureState::Valid, Some("Contoso Ltd."), "third party"),
        (SignatureState::Valid, None, "missing publisher"),
        (
            SignatureState::Invalid,
            Some("Microsoft Windows"),
            "invalid",
        ),
        (
            SignatureState::Unsigned,
            Some("Microsoft Windows"),
            "unsigned",
        ),
        (
            SignatureState::Unknown,
            Some("Microsoft Windows"),
            "unknown",
        ),
    ] {
        let report = scan_windows_root_executable(SignatureInspection {
            state,
            signer: signer.map(str::to_string),
            signer_cert_sha256: None,
        });
        assert!(
            report
                .facts
                .iter()
                .any(|fact| fact.kind == "path.windows_dir"),
            "{label} root executable must remain listed"
        );
        assert_eq!(report.summary.windows_dir_entries, 1, "{label}");
    }
}

fn scan_hidden_task(
    task_name: &str,
    author: &str,
    target_path: &str,
    signature: SignatureInspection,
) -> hunter_core::ScanReport {
    let mut startup = entry(
        SourceKind::ScheduledTask,
        task_name,
        target_path,
        vec![target(target_path, TargetRole::Executable)],
    );
    startup.metadata.insert("task.author".into(), author.into());
    startup
        .metadata
        .insert("task.source".into(), "schtasks".into());
    let collected = CollectedEntry::new(startup).with_fact(EntryFact::new(
        "task.hidden",
        "任务定义设置 Hidden=true",
        "fixture",
    ));
    scan_with(
        Collection {
            entries: vec![collected],
            coverage: vec![],
        },
        &EnvironmentInfo {
            temp_dirs: vec![],
            windows_dir: Some(PathBuf::from(r"C:\Windows")),
            env: vec![
                ("ProgramFiles".into(), r"C:\Program Files".into()),
                ("ProgramFiles(x86)".into(), r"C:\Program Files (x86)".into()),
                ("ProgramData".into(), r"C:\ProgramData".into()),
            ],
            hidden_exclusions: vec![],
        },
        &RootExecutableProbe { signature },
        &[],
        "fixture",
        1_700_000_000,
    )
}

fn scan_windows_builtin_task(
    task_name: &str,
    source: Option<&str>,
    source_relative: Option<&str>,
    target_path: &str,
    signature: SignatureInspection,
) -> hunter_core::ScanReport {
    let mut startup = entry(
        SourceKind::ScheduledTask,
        task_name,
        target_path,
        vec![target(target_path, TargetRole::Executable)],
    );
    if let Some(source) = source {
        startup.metadata.insert("task.source".into(), source.into());
    }
    if let Some(relative) = source_relative {
        startup
            .metadata
            .insert("task.source_relative".into(), relative.into());
    }
    startup
        .metadata
        .insert("task.com_handlers".into(), "0".into());
    let collected = CollectedEntry::new(startup).with_fact(EntryFact::new(
        "task.hidden",
        "任务定义设置 Hidden=true",
        "fixture",
    ));
    scan_with(
        Collection {
            entries: vec![collected],
            coverage: vec![],
        },
        &EnvironmentInfo {
            temp_dirs: vec![],
            windows_dir: Some(PathBuf::from(r"C:\Windows")),
            env: vec![
                ("ProgramFiles".into(), r"C:\Program Files".into()),
                ("ProgramFiles(x86)".into(), r"C:\Program Files (x86)".into()),
                ("ProgramData".into(), r"C:\ProgramData".into()),
            ],
            hidden_exclusions: vec![],
        },
        &RootExecutableProbe { signature },
        &[],
        "fixture",
        1_700_000_000,
    )
}

#[test]
fn windows_builtin_baseline_requires_real_source_and_action_evidence() {
    let microsoft_signed = SignatureInspection {
        state: SignatureState::Valid,
        signer: Some("Microsoft Corporation".into()),
        signer_cert_sha256: Some("a".repeat(64)),
    };
    let target = r"C:\Windows\System32\microsoft-signed-maintenance.exe";

    let no_leading_slash = scan_windows_builtin_task(
        r"Microsoft\Windows\Maintenance\Demo",
        Some("schtasks"),
        None,
        target,
        microsoft_signed.clone(),
    );
    assert!(
        !no_leading_slash
            .findings
            .iter()
            .any(|finding| finding.rule_id.starts_with("HUNTER-TASK-")),
        "canonicalized schtasks path must match the Windows baseline"
    );

    let direct = scan_windows_builtin_task(
        r"\Microsoft\Windows\Maintenance\Demo",
        Some("tasks_directory"),
        Some(r"\Microsoft\Windows\Maintenance\Demo"),
        target,
        microsoft_signed.clone(),
    );
    assert!(
        !direct
            .findings
            .iter()
            .any(|finding| finding.rule_id.starts_with("HUNTER-TASK-")),
        "verified direct task source and Microsoft action must be baseline"
    );

    let cases = [
        (
            "forged URI",
            r"\Microsoft\Windows\Maintenance\Demo",
            Some("tasks_directory"),
            Some(r"\Vendor\Updater"),
            target,
            microsoft_signed.clone(),
        ),
        (
            "missing source",
            r"\Microsoft\Windows\Maintenance\Demo",
            None,
            None,
            target,
            microsoft_signed.clone(),
        ),
        (
            "non-Microsoft signer",
            r"\Microsoft\Windows\Maintenance\Demo",
            Some("schtasks"),
            None,
            target,
            SignatureInspection {
                signer: Some("Contoso Ltd.".into()),
                ..microsoft_signed.clone()
            },
        ),
        (
            "target outside Microsoft install location",
            r"\Microsoft\Windows\Maintenance\Demo",
            Some("schtasks"),
            None,
            r"C:\Users\q\AppData\Local\microsoft-signed-updater.exe",
            microsoft_signed.clone(),
        ),
        (
            "invalid signature",
            r"\Microsoft\Windows\Maintenance\Demo",
            Some("schtasks"),
            None,
            target,
            SignatureInspection {
                state: SignatureState::Invalid,
                ..microsoft_signed.clone()
            },
        ),
    ];
    for (label, task_name, source, source_relative, target_path, signature) in cases {
        let report =
            scan_windows_builtin_task(task_name, source, source_relative, target_path, signature);
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.rule_id == "HUNTER-TASK-002"),
            "Windows baseline must not suppress hidden task when {label} is missing or invalid"
        );
    }
}

#[test]
fn windows_builtin_baseline_requires_resolved_com_handlers_and_keeps_strong_indicators() {
    let microsoft_signed = SignatureInspection {
        state: SignatureState::Valid,
        signer: Some("Microsoft Windows".into()),
        signer_cert_sha256: Some("a".repeat(64)),
    };
    let env = EnvironmentInfo {
        temp_dirs: vec![],
        windows_dir: Some(PathBuf::from(r"C:\Windows")),
        env: vec![],
        hidden_exclusions: vec![],
    };
    let hidden = || EntryFact::new("task.hidden", "任务定义设置 Hidden=true", "fixture");

    let mut unresolved = entry(
        SourceKind::ScheduledTask,
        r"\Microsoft\Windows\WDI\ResolutionHost",
        "",
        vec![],
    );
    unresolved
        .metadata
        .insert("task.source".into(), "schtasks".into());
    unresolved
        .metadata
        .insert("task.com_handlers".into(), "1".into());
    unresolved
        .metadata
        .insert("task.com_handler_targets".into(), "0".into());
    let unresolved_report = scan_with(
        Collection {
            entries: vec![CollectedEntry::new(unresolved).with_fact(hidden())],
            coverage: vec![],
        },
        &env,
        &RootExecutableProbe {
            signature: microsoft_signed.clone(),
        },
        &[],
        "fixture",
        1_700_000_000,
    );
    assert!(
        unresolved_report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "HUNTER-TASK-002")
    );

    let mut resolved = entry(
        SourceKind::ScheduledTask,
        r"\Microsoft\Windows\WDI\ResolutionHost",
        r"C:\Windows\System32\wdi.dll",
        vec![target(r"C:\Windows\System32\wdi.dll", TargetRole::Module)],
    );
    resolved
        .metadata
        .insert("task.source".into(), "schtasks".into());
    resolved
        .metadata
        .insert("task.com_handlers".into(), "1".into());
    resolved
        .metadata
        .insert("task.com_handler_targets".into(), "1".into());
    let resolved_report = scan_with(
        Collection {
            entries: vec![CollectedEntry::new(resolved).with_fact(hidden())],
            coverage: vec![],
        },
        &env,
        &RootExecutableProbe {
            signature: microsoft_signed.clone(),
        },
        &[],
        "fixture",
        1_700_000_000,
    );
    assert!(
        !resolved_report
            .findings
            .iter()
            .any(|finding| finding.rule_id.starts_with("HUNTER-TASK-"))
    );

    let mut strong = entry(
        SourceKind::ScheduledTask,
        r"\Microsoft\Windows\Maintenance\Demo",
        r"C:\Windows\System32\microsoft-signed-maintenance.exe",
        vec![target(
            r"C:\Windows\System32\microsoft-signed-maintenance.exe",
            TargetRole::Executable,
        )],
    );
    strong
        .metadata
        .insert("task.source".into(), "schtasks".into());
    strong
        .metadata
        .insert("task.com_handlers".into(), "0".into());
    let strong_report = scan_with(
        Collection {
            entries: vec![CollectedEntry::new(strong).with_fact(hidden()).with_fact(
                EntryFact::new("task.encoded_command", "encoded command preview", "fixture"),
            )],
            coverage: vec![],
        },
        &env,
        &RootExecutableProbe {
            signature: microsoft_signed.clone(),
        },
        &[],
        "fixture",
        1_700_000_000,
    );
    assert!(strong_report.findings.iter().any(|finding| {
        finding.rule_id == "HUNTER-TASK-001" && finding.severity == Severity::High
    }));

    let mut script_host = entry(
        SourceKind::ScheduledTask,
        r"\Microsoft\Windows\Maintenance\Demo",
        r"C:\Windows\System32\microsoft-signed-maintenance.exe",
        vec![target(
            r"C:\Windows\System32\microsoft-signed-maintenance.exe",
            TargetRole::Executable,
        )],
    );
    script_host
        .metadata
        .insert("task.source".into(), "schtasks".into());
    script_host
        .metadata
        .insert("task.com_handlers".into(), "0".into());
    let script_host_report = scan_with(
        Collection {
            entries: vec![
                CollectedEntry::new(script_host)
                    .with_fact(hidden())
                    .with_fact(EntryFact::new(
                        "task.action_script_host",
                        "cmd.exe",
                        "fixture",
                    )),
            ],
            coverage: vec![],
        },
        &env,
        &RootExecutableProbe {
            signature: microsoft_signed,
        },
        &[],
        "fixture",
        1_700_000_000,
    );
    assert!(
        script_host_report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "HUNTER-TASK-001")
    );
}

#[test]
fn hidden_microsoft_update_tasks_with_trusted_signed_targets_are_baseline() {
    let microsoft_signed = SignatureInspection {
        state: SignatureState::Valid,
        signer: Some("Microsoft Corporation".into()),
        signer_cert_sha256: Some("a".repeat(64)),
    };
    let trusted_target =
        r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\VSIXUpdater.exe";
    let baseline = scan_hidden_task(
        r"\Microsoft\VisualStudio\Updates\Demo",
        "Microsoft Visual Studio",
        trusted_target,
        microsoft_signed.clone(),
    );
    assert!(
        !baseline
            .findings
            .iter()
            .any(|finding| finding.rule_id.starts_with("HUNTER-TASK-")),
        "hidden Microsoft-authored update task must not produce a task lead"
    );
    let signature = baseline
        .facts
        .iter()
        .find(|fact| fact.kind == "pe.signature")
        .expect("signature fact");
    assert_eq!(signature.data["microsoft_install_location"], true);

    let cases = [
        (
            "non-Microsoft author",
            r"\Microsoft\VisualStudio\Updates\Demo",
            "Contoso",
            trusted_target,
            microsoft_signed.clone(),
        ),
        (
            "non-Microsoft signer",
            r"\Microsoft\VisualStudio\Updates\Demo",
            "Microsoft Visual Studio",
            trusted_target,
            SignatureInspection {
                signer: Some("Contoso Ltd.".into()),
                ..microsoft_signed.clone()
            },
        ),
        (
            "not a Microsoft install location",
            r"\Microsoft\VisualStudio\Updates\Demo",
            "Microsoft Visual Studio",
            r"C:\Users\q\AppData\Local\Vendor\Updater.exe",
            microsoft_signed.clone(),
        ),
        (
            "not a Microsoft task namespace",
            r"\Vendor\MicrosoftUpdater",
            "Microsoft Visual Studio",
            trusted_target,
            microsoft_signed.clone(),
        ),
        (
            "invalid Microsoft signature",
            r"\Microsoft\VisualStudio\Updates\Demo",
            "Microsoft Visual Studio",
            trusted_target,
            SignatureInspection {
                state: SignatureState::Invalid,
                ..microsoft_signed.clone()
            },
        ),
    ];
    for (label, task_name, author, target_path, signature) in cases {
        let report = scan_hidden_task(task_name, author, target_path, signature);
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.rule_id == "HUNTER-TASK-002"),
            "baseline must not suppress hidden task when {label} is missing or invalid"
        );
    }
}

#[test]
fn builtin_silver_fox_watchlist_alerts_on_same_directory_dll_even_when_not_imported() {
    for imported in [false, true] {
        let report = scan_watch_probe("version.dll", imported, "version.dll", &[]);
        let findings: Vec<_> = report
            .findings
            .iter()
            .filter(|finding| finding.rule_id == "HUNTER-DLL-002")
            .collect();
        assert_eq!(findings.len(), 1, "imported={imported}");
        assert_eq!(findings[0].severity, Severity::Medium);
        assert!(findings[0].summary.contains("内置"));
        assert!(findings[0].summary.contains("version.dll"));
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| finding.rule_id == "HUNTER-DLL-001"),
            "built-in watch hit should replace the generic import-shadow lead"
        );
        let sibling = report
            .facts
            .iter()
            .find(|fact| fact.kind == "dll.sibling")
            .expect("sibling fact");
        assert_eq!(sibling.data["builtin_watch"], true);
        assert_eq!(sibling.data["user_watch"], false);
        assert_eq!(sibling.data["watched"], true);
    }
}

#[test]
fn scan_reuses_probe_results_for_identical_targets() {
    let target_path = r"C:\Apps\shared-app.exe";
    let make_entry = |name: &str| {
        entry(
            SourceKind::RegistryRun,
            name,
            target_path,
            vec![target(target_path, TargetRole::Executable)],
        )
    };
    let collection = Collection {
        entries: vec![
            CollectedEntry::new(make_entry("First")),
            CollectedEntry::new(make_entry("Second")),
        ],
        coverage: vec![],
    };
    let probe = CountingProbe::default();
    let report = scan_with(
        collection,
        &EnvironmentInfo::default(),
        &probe,
        &[],
        "fixture",
        1_700_000_000,
    );
    assert_eq!(report.summary.entries, 2);
    assert_eq!(probe.observations.load(Ordering::SeqCst), 1);
    assert_eq!(probe.pe_inspections.load(Ordering::SeqCst), 1);
    assert_eq!(probe.signatures.load(Ordering::SeqCst), 1);
}

#[test]
fn custom_watch_dlls_remain_supported_alongside_builtin_names() {
    let report = scan_watch_probe(
        "custom_watch.dll",
        false,
        "custom_watch.dll",
        &["Custom_Watch.DLL".into()],
    );
    let finding = report
        .findings
        .iter()
        .find(|finding| finding.rule_id == "HUNTER-DLL-002")
        .expect("custom watch hit");
    assert!(finding.summary.contains("自定义"));
    assert!(finding.summary.contains("custom_watch.dll"));
    let sibling = report
        .facts
        .iter()
        .find(|fact| fact.kind == "dll.sibling")
        .expect("sibling fact");
    assert_eq!(sibling.data["builtin_watch"], false);
    assert_eq!(sibling.data["user_watch"], true);
}

#[test]
fn builtin_watch_severity_uses_dll_and_startup_exe_signatures() {
    let signed_builtin = scan_watch_probe_with(
        "libcef.dll",
        false,
        "libcef.dll",
        &[],
        SignatureState::Valid,
        SignatureState::Unknown,
        WatchSigners::default(),
    );
    let low = signed_builtin
        .findings
        .iter()
        .find(|finding| finding.rule_id == "HUNTER-DLL-002")
        .expect("signed builtin DLL still produces a low-priority lead");
    assert_eq!(low.severity, Severity::Low);

    let unsigned_beside_signed = scan_watch_probe_with(
        "wjcapture.dll",
        false,
        "wjcapture.dll",
        &[],
        SignatureState::Unsigned,
        SignatureState::Valid,
        WatchSigners::default(),
    );
    let high = unsigned_beside_signed
        .findings
        .iter()
        .find(|finding| finding.rule_id == "HUNTER-DLL-002")
        .expect("unsigned builtin DLL beside a signed EXE");
    assert_eq!(high.severity, Severity::High);

    let unknown = scan_watch_probe_with(
        "xpsplog.dll",
        false,
        "xpsplog.dll",
        &[],
        SignatureState::Unknown,
        SignatureState::Valid,
        WatchSigners::default(),
    );
    assert_eq!(
        unknown
            .findings
            .iter()
            .find(|finding| finding.rule_id == "HUNTER-DLL-002")
            .expect("unknown signature stays a medium lead")
            .severity,
        Severity::Medium
    );
}

#[test]
fn valid_dll_with_same_signer_identity_is_not_listed_as_a_candidate() {
    let same_certificate = WatchSigners {
        candidate_signer: Some("Contoso Ltd."),
        candidate_cert_sha256: Some("aaaaaaaaaaaaaaaa"),
        exe_signer: Some("Contoso Ltd."),
        exe_cert_sha256: Some("aaaaaaaaaaaaaaaa"),
    };
    let hidden = scan_watch_probe_with(
        "libcef.dll",
        true,
        "libcef.dll",
        &[],
        SignatureState::Valid,
        SignatureState::Valid,
        same_certificate,
    );
    assert!(
        !hidden.facts.iter().any(|fact| fact.kind == "dll.sibling"),
        "same valid signer should remove the sibling from the report"
    );
    assert!(
        !hidden
            .findings
            .iter()
            .any(|finding| finding.rule_id.starts_with("HUNTER-DLL-"))
    );

    let renewed_certificate = WatchSigners {
        candidate_signer: Some("CONTOSO LTD."),
        candidate_cert_sha256: Some("bbbbbbbbbbbbbbbb"),
        ..same_certificate
    };
    let renewed = scan_watch_probe_with(
        "libcef.dll",
        false,
        "libcef.dll",
        &[],
        SignatureState::Valid,
        SignatureState::Valid,
        renewed_certificate,
    );
    assert!(
        !renewed.facts.iter().any(|fact| fact.kind == "dll.sibling"),
        "same publisher with a renewed certificate should also be removed"
    );

    let different_signer = WatchSigners {
        candidate_signer: Some("Fabrikam Ltd."),
        candidate_cert_sha256: Some("bbbbbbbbbbbbbbbb"),
        ..same_certificate
    };
    let different = scan_watch_probe_with(
        "libcef.dll",
        false,
        "libcef.dll",
        &[],
        SignatureState::Valid,
        SignatureState::Valid,
        different_signer,
    );
    let sibling = different
        .facts
        .iter()
        .find(|fact| fact.kind == "dll.sibling")
        .expect("a different valid publisher remains visible");
    assert_eq!(sibling.data["signer"], "Fabrikam Ltd.");
    assert_eq!(sibling.data["signer_cert_sha256"], "bbbbbbbbbbbbbbbb");
    assert!(
        different
            .findings
            .iter()
            .any(|finding| finding.rule_id == "HUNTER-DLL-002")
    );

    let missing_identity = WatchSigners {
        candidate_signer: None,
        candidate_cert_sha256: None,
        exe_signer: None,
        exe_cert_sha256: None,
    };
    let unknown_identity = scan_watch_probe_with(
        "libcef.dll",
        false,
        "libcef.dll",
        &[],
        SignatureState::Valid,
        SignatureState::Valid,
        missing_identity,
    );
    assert!(
        unknown_identity
            .facts
            .iter()
            .any(|fact| fact.kind == "dll.sibling"),
        "missing signer identity must not suppress a candidate"
    );

    let invalid_candidate = scan_watch_probe_with(
        "libcef.dll",
        false,
        "libcef.dll",
        &[],
        SignatureState::Invalid,
        SignatureState::Valid,
        same_certificate,
    );
    assert!(
        invalid_candidate
            .facts
            .iter()
            .any(|fact| fact.kind == "dll.sibling")
    );
}

#[test]
fn valid_microsoft_signed_vc_runtimes_are_baseline_dependencies() {
    let microsoft_runtime = WatchSigners {
        candidate_signer: Some("Microsoft Windows Software Compatibility Publisher"),
        candidate_cert_sha256: Some("runtime-cert"),
        exe_signer: Some("Python Software Foundation"),
        exe_cert_sha256: Some("python-cert"),
    };
    for name in [
        "api-ms-win-crt-runtime-l1-1-0.dll",
        "ucrtbase.dll",
        "msvcp140.dll",
        "msvcr90.dll",
        "vcruntime140.dll",
    ] {
        let report = scan_watch_probe_with(
            name,
            true,
            "version.dll",
            &[],
            SignatureState::Valid,
            SignatureState::Valid,
            microsoft_runtime,
        );
        assert!(
            !report.facts.iter().any(|fact| fact.kind == "dll.sibling"),
            "valid Microsoft-signed VC runtime should be treated as baseline: {name}"
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| finding.rule_id.starts_with("HUNTER-DLL-"))
        );
    }

    let non_runtime = scan_watch_probe_with(
        "custom.dll",
        true,
        "version.dll",
        &[],
        SignatureState::Valid,
        SignatureState::Valid,
        microsoft_runtime,
    );
    assert!(
        non_runtime
            .facts
            .iter()
            .any(|fact| fact.kind == "dll.sibling"),
        "non-runtime DLLs must not be suppressed by the VC runtime baseline"
    );

    let other_signer = WatchSigners {
        candidate_signer: Some("Contoso Ltd."),
        ..microsoft_runtime
    };
    let wrong_publisher = scan_watch_probe_with(
        "vcruntime140.dll",
        true,
        "version.dll",
        &[],
        SignatureState::Valid,
        SignatureState::Valid,
        other_signer,
    );
    assert!(
        wrong_publisher
            .facts
            .iter()
            .any(|fact| fact.kind == "dll.sibling")
    );

    let invalid_runtime = scan_watch_probe_with(
        "vcruntime140.dll",
        true,
        "version.dll",
        &[],
        SignatureState::Invalid,
        SignatureState::Valid,
        microsoft_runtime,
    );
    assert!(
        invalid_runtime
            .facts
            .iter()
            .any(|fact| fact.kind == "dll.sibling")
    );
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_dir(tag: &str) -> PathBuf {
    let id = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!("hunter-{tag}-{}-{id}", std::process::id()));
    fs::create_dir_all(&path).unwrap();
    path
}

#[cfg(windows)]
fn mark_hidden(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_HIDDEN, SetFileAttributesW};
    use windows::core::PCWSTR;

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe { SetFileAttributesW(PCWSTR(wide.as_ptr()), FILE_ATTRIBUTE_HIDDEN).unwrap() };
}

#[cfg(not(windows))]
fn mark_hidden(_path: &Path) {}

#[test]
fn real_probe_detects_hidden_target_in_temp_without_modifying_it() {
    let root = unique_dir("hidden");
    let file = root.join(".hidden-tool");
    fs::write(&file, b"fixture-must-not-change").unwrap();
    // Unix uses a dot-prefixed basename. Windows needs the real FILE_ATTRIBUTE_HIDDEN
    // bit, which also verifies that we report a hidden target itself.
    mark_hidden(&file);
    let before = fs::read(&file).unwrap();
    let entry = entry(
        SourceKind::XdgAutostart,
        "hidden-fixture",
        &file.to_string_lossy(),
        vec![target(&file.to_string_lossy(), TargetRole::Executable)],
    );
    let collection = Collection {
        entries: vec![CollectedEntry::new(entry)],
        coverage: vec![],
    };
    let env = EnvironmentInfo {
        temp_dirs: vec![root.clone()],
        windows_dir: None,
        env: vec![],
        hidden_exclusions: vec![],
    };
    let report = scan_with(collection, &env, &SystemProbe, &[], "fixture", 1);
    assert!(report.facts.iter().any(|fact| fact.kind == "path.hidden"));
    assert!(report.facts.iter().any(|fact| fact.kind == "path.temp"));
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "HUNTER-TEMP-002")
    );
    let hidden_finding = report
        .findings
        .iter()
        .find(|finding| finding.rule_id == "HUNTER-HIDDEN-001")
        .expect("a hidden target file itself is a finding");
    assert_eq!(hidden_finding.severity, Severity::High);
    assert_eq!(fs::read(&file).unwrap(), before);
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn hidden_target_in_an_excluded_path_is_an_info_fact_not_a_finding() {
    let root = unique_dir("hidden-excluded");
    let file = root.join(".hidden-excluded-tool");
    fs::write(&file, b"fixture").unwrap();
    mark_hidden(&file);
    let entry = entry(
        SourceKind::XdgAutostart,
        "excluded-hidden-fixture",
        &file.to_string_lossy(),
        vec![target(&file.to_string_lossy(), TargetRole::Executable)],
    );
    let collection = Collection {
        entries: vec![CollectedEntry::new(entry)],
        coverage: vec![],
    };
    let env = EnvironmentInfo {
        temp_dirs: vec![],
        windows_dir: None,
        env: vec![],
        hidden_exclusions: vec![root.clone()],
    };
    let report = scan_with(collection, &env, &SystemProbe, &[], "fixture", 1);
    assert!(
        report
            .facts
            .iter()
            .any(|fact| fact.kind == "path.hidden_excluded"),
        "excluded hidden file should remain visible as an informational fact"
    );
    assert!(!report.facts.iter().any(|fact| fact.kind == "path.hidden"));
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.rule_id.starts_with("HUNTER-HIDDEN"))
    );
    fs::remove_dir_all(&root).unwrap();
}

#[cfg(windows)]
#[test]
fn protected_windows_package_paths_are_builtin_hidden_exclusions() {
    let env = EnvironmentInfo {
        temp_dirs: vec![],
        windows_dir: Some(PathBuf::from(r"C:\Windows")),
        env: vec![("ProgramFiles".into(), r"C:\Program Files".into())],
        hidden_exclusions: vec![],
    };
    let store_file =
        path_observation(r"C:\Program Files\WindowsApps\Vendor.App_1.0_x64__abc\Vendor\app.exe");
    let store_reason =
        hidden_exclusion_reason(Path::new(&store_file.display_path), &store_file, &env)
            .expect("WindowsApps is a built-in exclusion");
    assert!(store_reason.contains("WindowsApps"), "{store_reason}");

    let component_file = path_observation(r"C:\Windows\WinSxS\amd64_demo\app.exe");
    assert!(
        hidden_exclusion_reason(
            Path::new(&component_file.display_path),
            &component_file,
            &env
        )
        .is_some_and(|reason| reason.contains("Windows 组件存储"))
    );

    let ordinary_system_file = path_observation(r"C:\Windows\System32\demo.exe");
    assert!(
        hidden_exclusion_reason(
            Path::new(&ordinary_system_file.display_path),
            &ordinary_system_file,
            &env
        )
        .is_none(),
        "ordinary Windows paths must not be excluded wholesale"
    );

    let profile_file = path_observation("/home/alice/.profile");
    assert!(
        hidden_exclusion_reason(Path::new(&profile_file.display_path), &profile_file, &env)
            .is_some_and(|reason| reason.contains("用户登录环境点文件"))
    );
}

#[cfg(windows)]
#[test]
fn visible_startup_target_under_hidden_appdata_is_not_reported_as_hidden() {
    let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") else {
        return;
    };
    let id = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let root = PathBuf::from(local_app_data).join(format!(
        "hunter-visible-appdata-fixture-{}-{id}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    let file = root.join("visible-tool.exe");
    fs::write(&file, b"fixture").unwrap();

    let observation = SystemProbe.observe_path(&file, &EnvironmentInfo::current());
    let reasons = observation.hidden_reasons.clone();
    fs::remove_dir_all(&root).unwrap();
    assert!(
        reasons.is_empty(),
        "hidden-by-default AppData must not be treated as a hidden startup lead: {reasons:?}"
    );
}

#[cfg(unix)]
#[test]
fn unix_dot_configuration_ancestors_are_normal_but_dot_target_is_hidden() {
    let root = unique_dir("unix-dot-config");
    let config_dir = root.join(".config/autostart");
    fs::create_dir_all(&config_dir).unwrap();
    let visible_target = config_dir.join("visible-tool");
    fs::write(&visible_target, b"fixture").unwrap();
    let hidden_target = root.join(".hidden-tool");
    fs::write(&hidden_target, b"fixture").unwrap();

    let env = EnvironmentInfo {
        temp_dirs: vec![],
        windows_dir: None,
        env: vec![],
        hidden_exclusions: vec![],
    };
    let visible_observation = SystemProbe.observe_path(&visible_target, &env);
    let hidden_observation = SystemProbe.observe_path(&hidden_target, &env);
    let visible_reasons = visible_observation.hidden_reasons.clone();
    let hidden_reasons = hidden_observation.hidden_reasons.clone();
    fs::remove_dir_all(&root).unwrap();

    assert!(
        visible_reasons.is_empty(),
        "~/.config ancestors must not make a visible target hidden: {visible_reasons:?}"
    );
    assert!(
        hidden_reasons
            .iter()
            .any(|reason| reason.starts_with("点前缀：")),
        "a dot-prefixed target itself is still a hidden indicator"
    );
}

#[test]
fn command_launch_specs_cover_linux_scripts() {
    let launch = make_launch(
        "/usr/bin/python3",
        "/opt/demo/run.py --background",
        None,
        None,
    );
    assert!(
        launch
            .targets
            .iter()
            .any(|target| target.role == TargetRole::Script && target.path == "/opt/demo/run.py")
    );
    assert!(
        launch
            .targets
            .iter()
            .any(|target| target.role == TargetRole::Executable)
    );
}

#[test]
fn linux_fixture_collects_systemd_xdg_cron_rc_local_and_sysv() {
    let root = unique_dir("linux");
    let etc = root.join("etc");
    let run = root.join("run");
    let usr_lib = root.join("usr/lib");
    let home = root.join("home/demo");
    let unit_dir = etc.join("systemd/system");
    let wants = unit_dir.join("multi-user.target.wants");
    fs::create_dir_all(&wants).unwrap();
    fs::write(
        unit_dir.join("demo.service"),
        "[Unit]\nDescription=Demo service\n[Service]\nExecStart=/opt/demo/server --serve\n",
    )
    .unwrap();
    fs::write(wants.join("demo.service"), b"").unwrap();
    fs::write(
        unit_dir.join("backup.timer"),
        "[Unit]\nDescription=Backup timer\n[Timer]\nUnit=backup.service\nOnCalendar=hourly\n",
    )
    .unwrap();
    fs::write(wants.join("backup.timer"), b"").unwrap();
    fs::write(
        unit_dir.join("backup.service"),
        "[Service]\nExecStart=-/opt/backup/run.sh\n",
    )
    .unwrap();
    let autostart = home.join(".config/autostart");
    fs::create_dir_all(&autostart).unwrap();
    fs::write(
        autostart.join("demo.desktop"),
        "[Desktop Entry]\nName=Demo Desktop\nExec=/opt/desktop/demo --minimized\nHidden=false\n",
    )
    .unwrap();
    fs::create_dir_all(etc.join("cron.d")).unwrap();
    fs::write(
        etc.join("cron.d/demo"),
        "# comment\n*/5 * * * * root /opt/cron/run --quiet\n",
    )
    .unwrap();
    fs::create_dir_all(etc.join("rc.d")).unwrap();
    fs::write(
        etc.join("rc.local"),
        "#!/bin/sh\n/opt/rc/local --start\nexit 0\n",
    )
    .unwrap();
    fs::create_dir_all(etc.join("rc2.d")).unwrap();
    fs::write(etc.join("rc2.d/S10demo"), b"init").unwrap();

    let roots = LinuxRoots {
        etc: etc.clone(),
        run: run.clone(),
        usr_lib: usr_lib.clone(),
        home: Some(home),
        var_spool_cron: root.join("var/spool/cron"),
        systemd_system: vec![
            etc.join("systemd/system"),
            run.join("systemd/system"),
            usr_lib.join("systemd/system"),
        ],
        systemd_user: vec![etc.join("systemd/user")],
        etc_xdg_autostart: etc.join("xdg/autostart"),
    };
    let collection = collect_linux(&roots);
    let names: Vec<(&str, &str)> = collection
        .entries
        .iter()
        .map(|item| (item.entry.name.as_str(), item.entry.origin.as_str()))
        .collect();
    assert!(
        collection
            .entries
            .iter()
            .any(|item| item.entry.name == "demo.service")
    );
    assert!(
        collection
            .entries
            .iter()
            .any(|item| item.entry.name == "backup.timer")
    );
    assert!(
        collection
            .entries
            .iter()
            .any(|item| item.entry.name == "backup.service")
    );
    assert!(
        collection
            .entries
            .iter()
            .any(|item| item.entry.name == "Demo Desktop")
    );
    assert!(
        collection
            .entries
            .iter()
            .any(|item| item.entry.name == "*/5 * * * *"),
        "cron entry missing; names: {:?}",
        collection
            .entries
            .iter()
            .map(|item| &item.entry.name)
            .collect::<Vec<_>>()
    );
    assert!(
        collection
            .entries
            .iter()
            .any(|item| item.entry.source == SourceKind::RcLocal)
    );
    assert!(
        collection
            .entries
            .iter()
            .any(|item| item.entry.source == SourceKind::SysVInit)
    );
    assert!(
        collection
            .coverage
            .iter()
            .any(|coverage| coverage.source == "cron")
    );
    assert!(
        names.len() >= 7,
        "expected systemd, timer, XDG, cron, rc.local and SysV entries, got {names:?}"
    );
    fs::remove_dir_all(&root).unwrap();
}
