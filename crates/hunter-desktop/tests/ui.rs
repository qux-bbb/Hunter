use gpui_kit::base::Root;
use gpui_kit::test::TestWindowExt as _;
use gpui_kit::{AppContext as _, Entity, TestAppContext, TestDispatcher, WindowHandle, px, size};
use hunter_ai::Privacy;
use hunter_core::{
    Coverage, CoverageStatus, Fact, Finding, LaunchSpec, ScanReport, Scope, Severity, SourceKind,
    StartupEntry,
};
use hunter_desktop::app::HunterApp;
use hunter_desktop::view_model::{CategoryFilter, detail_for};
use serde_json::json;

fn fixture_report() -> ScanReport {
    let mut report = ScanReport::empty("windows", 1_735_000_000);
    report.entries.push(StartupEntry {
        id: "E0001".into(),
        source: SourceKind::RegistryRun,
        scope: Scope::User,
        name: "Hidden Temp Tool".into(),
        description: "fixture".into(),
        origin: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Demo".into(),
        enabled: true,
        launch: LaunchSpec {
            command_line: r"C:\Users\demo\AppData\Local\Temp\demo.exe".into(),
            executable: Some(r"C:\Users\demo\AppData\Local\Temp\demo.exe".into()),
            arguments: vec![],
            working_directory: None,
            targets: vec![],
        },
        metadata: Default::default(),
    });
    report.entries.push(StartupEntry {
        id: "E0002".into(),
        source: SourceKind::SystemdService,
        scope: Scope::System,
        name: "example.service".into(),
        description: "fixture".into(),
        origin: "/etc/systemd/system/example.service".into(),
        enabled: true,
        launch: LaunchSpec {
            command_line: "/opt/example/bin/server".into(),
            executable: Some("/opt/example/bin/server".into()),
            arguments: vec![],
            working_directory: None,
            targets: vec![],
        },
        metadata: Default::default(),
    });
    report.facts.push(Fact {
        id: "F0001".into(),
        entry_id: Some("E0001".into()),
        kind: "path.hidden".into(),
        summary: "目标带隐藏属性".into(),
        evidence: "fixture".into(),
        data: json!({"reasons": ["隐藏属性"]}),
    });
    report.facts.push(Fact {
        id: "F0002".into(),
        entry_id: Some("E0001".into()),
        kind: "path.temp".into(),
        summary: "目标位于临时目录".into(),
        evidence: "fixture".into(),
        data: json!({}),
    });
    report.findings.push(Finding {
        id: "K0001".into(),
        rule_id: "HUNTER-TEMP-002".into(),
        rule_version: 1,
        title: "临时目录中的隐藏启动目标".into(),
        severity: Severity::High,
        category: "temp".into(),
        entry_ids: vec!["E0001".into()],
        fact_ids: vec!["F0001".into(), "F0002".into()],
        summary: "fixture finding".into(),
        explanation: "fixture explanation".into(),
        benign_explanations: vec!["正常安装器也可能如此".into()],
        next_steps: vec!["核对来源".into()],
    });
    report.coverage.push(Coverage {
        source: "fixture".into(),
        important: true,
        status: CoverageStatus::Complete,
        checked: 2,
        note: "fixture complete".into(),
    });
    report.refresh_summary();
    report
}

fn fixture_finding(id: &str, entry_id: &str, severity: Severity) -> Finding {
    Finding {
        id: id.into(),
        rule_id: format!("HUNTER-TEST-{id}"),
        rule_version: 1,
        title: format!("fixture {id}"),
        severity,
        category: "test".into(),
        entry_ids: vec![entry_id.into()],
        fact_ids: vec![],
        summary: "fixture severity".into(),
        explanation: "fixture explanation".into(),
        benign_explanations: vec![],
        next_steps: vec![],
    }
}

fn open_root_window(
    cx: &mut TestAppContext,
    report: ScanReport,
) -> (WindowHandle<Root>, Entity<HunterApp>) {
    open_root_window_from(cx, Some(report))
}

fn open_root_window_from(
    cx: &mut TestAppContext,
    report: Option<ScanReport>,
) -> (WindowHandle<Root>, Entity<HunterApp>) {
    let mut content = None;
    let handle = cx.open_window(size(px(1280.), px(840.)), |window, cx| {
        let view = cx.new(|cx| HunterApp::new(window, cx, report));
        content = Some(view.clone());
        Root::new(view, window, cx)
    });
    (handle, content.expect("window builder ran"))
}

fn test_context() -> TestAppContext {
    TestAppContext::build(TestDispatcher::new(0), Some("hunter_ui_test"))
}

#[test]
fn opening_without_report_does_not_scan_automatically() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let (handle, app) = open_root_window_from(&mut cx, None);
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(app.read(cx).scan_is_idle());
        assert!(app.read(cx).report().is_none());
        assert!(window.find("start-scan").visible());
        #[cfg(windows)]
        assert!(window.find("scan-admin-hint").visible());
    })
    .unwrap();
}

#[test]
fn open_report_uses_native_picker_and_shows_report_location() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let report_path = std::env::temp_dir().join(format!(
        "hunter-ui-open-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(
        &report_path,
        serde_json::to_string_pretty(&fixture_report()).unwrap(),
    )
    .unwrap();
    let (handle, app) = open_root_window_from(&mut cx, None);
    let window_handle = gpui_kit::AnyWindowHandle::from(handle);

    cx.update_window(window_handle, |_, window, cx| {
        window.render_frame(cx);
        window.click("open-report", cx);
    })
    .unwrap();
    assert!(cx.did_prompt_for_paths());
    cx.simulate_path_prompt_response(|_| None);
    cx.run_until_parked();
    cx.update_window(window_handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.find("import-path").visible());
        assert!(window.find("choose-report").visible());
        assert!(app.read(cx).report().is_none());
        window.click("choose-report", cx);
    })
    .unwrap();

    assert!(cx.did_prompt_for_paths());
    let selected = report_path.clone();
    cx.simulate_path_prompt_response(move |options| {
        assert!(options.files);
        assert!(!options.directories);
        assert!(!options.multiple);
        Some(vec![selected.clone()])
    });
    cx.run_until_parked();
    cx.update_window(window_handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(app.read(cx).report().is_some());
        assert!(window.find("open-report-folder").visible());
        assert!(window.try_find("import-path").is_none());
        window.click("dismiss-report-bar", cx);
        window.render_frame(cx);
        assert!(window.try_find("open-report-folder").is_none());
    })
    .unwrap();

    std::fs::remove_file(&report_path).unwrap();
}

#[test]
fn detail_raw_fields_expose_working_copy_controls() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let mut report = fixture_report();
    let metadata_value = r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    report.entries[0]
        .metadata
        .insert("registry.key".into(), metadata_value.into());
    let origin = report.entries[0].origin.clone();
    let command = report.entries[0].launch.command_line.clone();
    let (handle, _) = open_root_window(&mut cx, report);
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.find("copy-detail-E0001-origin").visible());
        window.click("copy-detail-E0001-origin", cx);
        assert_eq!(
            cx.read_from_clipboard()
                .and_then(|item| item.text())
                .as_deref(),
            Some(origin.as_str())
        );

        assert!(window.find("copy-detail-E0001-command").visible());
        window.click("copy-detail-E0001-command", cx);
        assert_eq!(
            cx.read_from_clipboard()
                .and_then(|item| item.text())
                .as_deref(),
            Some(command.as_str())
        );

        assert!(window.find("copy-detail-E0001-meta-registry.key").visible());
        window.click("copy-detail-E0001-meta-registry.key", cx);
        assert_eq!(
            cx.read_from_clipboard()
                .and_then(|item| item.text())
                .as_deref(),
            Some(metadata_value)
        );
    })
    .unwrap();
}

#[test]
fn detail_text_can_be_selected_and_copied_with_ctrl_c() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let report = fixture_report();
    let origin = report.entries[0].origin.clone();
    let (handle, _) = open_root_window(&mut cx, report);
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let bounds = window.find("copy-detail-E0001-origin-value-box").bounds();
        let y = bounds.origin.y + bounds.size.height / 2.;
        window.drag(
            gpui_kit::point(bounds.origin.x + px(3.), y),
            gpui_kit::point(bounds.origin.x + bounds.size.width - px(3.), y),
            cx,
        );
        window.press("ctrl-c", cx);
        assert_eq!(
            cx.read_from_clipboard()
                .and_then(|item| item.text())
                .as_deref(),
            Some(origin.as_str())
        );
    })
    .unwrap();
}

#[test]
fn export_writes_reports_and_shows_an_open_folder_action() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let (handle, app) = open_root_window(&mut cx, fixture_report());
    let directory = std::env::temp_dir().join(format!(
        "hunter-ui-export-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    cx.update_window(handle.into(), |_, window, cx| {
        let first = app.update(cx, |app, cx| app.export_report_to(&directory, cx).unwrap());
        let original_json = std::fs::read_to_string(first.join("hunter-report.json")).unwrap();
        let second = app.update(cx, |app, cx| app.export_report_to(&directory, cx).unwrap());
        assert_eq!(second, directory.join("hunter-export-1"));
        assert_eq!(
            std::fs::read_to_string(first.join("hunter-report.json")).unwrap(),
            original_json,
            "existing report must not be overwritten"
        );
        window.render_frame(cx);
        assert!(window.find("open-export-folder").visible());
        assert!(window.find("dismiss-export-bar").visible());
        assert!(
            window
                .try_find("open-export-folder")
                .is_some_and(|snapshot| snapshot.visible())
        );

        window.click("dismiss-export-bar", cx);
        window.render_frame(cx);
        assert!(window.try_find("open-export-folder").is_none());
    })
    .unwrap();

    let json = std::fs::read_to_string(directory.join("hunter-report.json")).unwrap();
    let report: ScanReport = serde_json::from_str(&json).unwrap();
    assert_eq!(report.summary.entries, 2);
    assert!(directory.join("hunter-report.md").is_file());
    assert!(
        directory
            .join("hunter-export-1")
            .join("hunter-report.json")
            .is_file()
    );
    assert!(
        directory
            .join("hunter-export-1")
            .join("hunter-report.md")
            .is_file()
    );
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn export_button_uses_the_native_folder_picker() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let (handle, app) = open_root_window(&mut cx, fixture_report());
    let window_handle = gpui_kit::AnyWindowHandle::from(handle);
    let directory = std::env::temp_dir().join(format!(
        "hunter-ui-export-picker-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&directory);

    cx.update_window(window_handle, |_, window, cx| {
        window.render_frame(cx);
        window.click("export", cx);
    })
    .unwrap();
    assert!(cx.did_prompt_for_paths());
    let selected = directory.clone();
    cx.simulate_path_prompt_response(move |options| {
        assert!(!options.files);
        assert!(options.directories);
        assert!(!options.multiple);
        Some(vec![selected.clone()])
    });
    cx.run_until_parked();
    cx.update_window(window_handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(app.read(cx).report().is_some());
        assert!(window.find("open-export-folder").visible());
    })
    .unwrap();

    assert!(directory.join("hunter-report.json").is_file());
    assert!(directory.join("hunter-report.md").is_file());
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn filters_select_rows_and_survive_empty_categories() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let (handle, app) = open_root_window(&mut cx, fixture_report());
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(app.read(cx).selected_entry(), Some("E0001"));
        assert!(window.find("rescan").visible());
        window.click("chip-category-scheduled_task", cx);
        assert_eq!(app.read(cx).active_category(), CategoryFilter::Tasks);
        assert_eq!(app.read(cx).selected_entry(), None);
        window.render_frame(cx);
        window.click("chip-category-hidden", cx);
        assert_eq!(app.read(cx).active_category(), CategoryFilter::Hidden);
        assert_eq!(app.read(cx).selected_entry(), Some("E0001"));
        window.render_frame(cx);
        window.click("chip-category-all", cx);
        assert_eq!(app.read(cx).selected_entry(), Some("E0001"));
        window.render_frame(cx);
        window.click("entry-row-1", cx);
        assert_eq!(app.read(cx).selected_entry(), Some("E0002"));
        let detail = detail_for(app.read(cx).report().unwrap(), "E0002").unwrap();
        assert_eq!(detail.name, "example.service");
    })
    .unwrap();
}

#[test]
fn typing_in_search_filters_through_the_kit_input() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let (handle, app) = open_root_window(&mut cx, fixture_report());
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        window.click("search", cx);
        window.input("systemd", cx);
        assert_eq!(app.read(cx).selected_entry(), Some("E0002"));
    })
    .unwrap();
}

#[test]
fn ai_panel_only_exposes_send_after_local_preview_is_prepared() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let (handle, app) = open_root_window(&mut cx, fixture_report());
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        window.click("toggle-ai", cx);
        window.render_frame(cx);
        assert!(app.read(cx).ai_is_open());
        window.click("prepare-ai", cx);
        let preview = app
            .read(cx)
            .ai_preview()
            .cloned()
            .expect("preview prepared");
        assert!(preview.included_fact_ids.contains(&"F0001".to_string()));
        assert!(preview.preview.contains("F0001"));
        window.render_frame(cx);
        window.click("toggle-privacy", cx);
        assert_eq!(app.read(cx).privacy_mode(), Privacy::Detailed);
        assert!(app.read(cx).ai_preview().is_none());
    })
    .unwrap();
}

#[test]
fn ai_preview_text_can_be_selected_and_copied() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let (handle, app) = open_root_window(&mut cx, fixture_report());
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        window.click("toggle-ai", cx);
        window.render_frame(cx);
        window.click("prepare-ai", cx);
        window.render_frame(cx);
        window.scroll(
            "ai-scroll",
            gpui_kit::ScrollDelta::Pixels(gpui_kit::point(px(0.), px(-500.))),
            cx,
        );
        window.render_frame(cx);
        let preview = app
            .read(cx)
            .ai_preview()
            .cloned()
            .expect("preview prepared");
        let bounds = window.find("ai-preview").bounds();
        let y = bounds.origin.y + px(14.);
        window.drag(
            gpui_kit::point(bounds.origin.x + px(16.), y),
            gpui_kit::point(bounds.origin.x + bounds.size.width - px(16.), y),
            cx,
        );
        window.press("ctrl-c", cx);
        let copied = cx
            .read_from_clipboard()
            .and_then(|item| item.text())
            .expect("selection copied to clipboard");
        assert!(!copied.trim().is_empty());
        assert!(preview.preview.contains(copied.trim()));
    })
    .unwrap();
}

#[test]
fn severity_stat_cards_filter_rows_and_expose_low_priority() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let mut report = fixture_report();
    let mut low_entry = report.entries[1].clone();
    low_entry.id = "E0003".into();
    low_entry.name = "low.service".into();
    report.entries.push(low_entry);
    report
        .findings
        .push(fixture_finding("K0002", "E0002", Severity::Medium));
    report
        .findings
        .push(fixture_finding("K0003", "E0003", Severity::Low));
    report.refresh_summary();
    let (handle, app) = open_root_window(&mut cx, report);
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.find("stat-high").visible());
        assert!(window.find("stat-medium").visible());
        assert!(window.find("stat-low").visible());
        assert!(window.find("stat-windows_dir").visible());

        window.click("stat-low", cx);
        window.render_frame(cx);
        assert_eq!(app.read(cx).active_category(), CategoryFilter::Low);
        assert_eq!(app.read(cx).selected_entry(), Some("E0003"));

        window.click("stat-medium", cx);
        window.render_frame(cx);
        assert_eq!(app.read(cx).active_category(), CategoryFilter::Medium);
        assert_eq!(app.read(cx).selected_entry(), Some("E0002"));

        window.click("chip-category-low", cx);
        window.render_frame(cx);
        assert_eq!(app.read(cx).active_category(), CategoryFilter::Low);
        assert_eq!(app.read(cx).selected_entry(), Some("E0003"));

        window.click("stat-all", cx);
        window.render_frame(cx);
        assert_eq!(app.read(cx).active_category(), CategoryFilter::All);
        assert!(app.read(cx).selected_entry().is_some());
    })
    .unwrap();
}

#[test]
fn linux_reports_hide_windows_only_statistics() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let mut report = fixture_report();
    report.platform = "linux".into();
    report.refresh_summary();
    let (handle, _) = open_root_window(&mut cx, report);
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("stat-windows_dir").is_none());
        assert!(window.find("stat-low").visible());
    })
    .unwrap();
}

#[test]
fn coverage_gap_details_expand_and_collapse() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let mut report = fixture_report();
    report.coverage.push(Coverage {
        source: "long-gap-source".into(),
        important: true,
        status: CoverageStatus::Partial,
        checked: 3,
        note: "一条需要展开后才能完整阅读的覆盖说明".into(),
    });
    report.refresh_summary();
    let (handle, _) = open_root_window(&mut cx, report);
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("coverage-detail-0").is_none());
        window.click("toggle-coverage", cx);
        window.render_frame(cx);
        assert!(window.find("coverage-detail-0").visible());
        window.click("toggle-coverage", cx);
        window.render_frame(cx);
        assert!(window.try_find("coverage-detail-0").is_none());
    })
    .unwrap();
}

#[test]
fn keyboard_shortcuts_navigate_rows_focus_search_and_close_ai() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let (handle, app) = open_root_window(&mut cx, fixture_report());
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        window.click("entry-row-0", cx);
        window.render_frame(cx);
        assert_eq!(app.read(cx).selected_entry(), Some("E0001"));

        window.press("down", cx);
        assert_eq!(app.read(cx).selected_entry(), Some("E0002"));
        window.press("up", cx);
        assert_eq!(app.read(cx).selected_entry(), Some("E0001"));

        window.press("ctrl-f", cx);
        window.input("systemd", cx);
        assert_eq!(app.read(cx).selected_entry(), Some("E0002"));
        window.press("up", cx);
        assert_eq!(
            app.read(cx).selected_entry(),
            Some("E0002"),
            "arrow keys must stay inside a focused text input"
        );
        window.press("escape", cx);
        window.press("ctrl-f", cx);
        window.input("temp", cx);
        assert_eq!(
            app.read(cx).selected_entry(),
            Some("E0001"),
            "Escape must clear the previous search before new text is entered"
        );

        window.click("toggle-ai", cx);
        window.render_frame(cx);
        assert!(app.read(cx).ai_is_open());
        window.press("escape", cx);
        window.render_frame(cx);
        assert!(!app.read(cx).ai_is_open());
    })
    .unwrap();
}

#[test]
fn ctrl_o_and_ctrl_e_open_native_pickers() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let (handle, _) = open_root_window(&mut cx, fixture_report());
    let window_handle = gpui_kit::AnyWindowHandle::from(handle);

    cx.update_window(window_handle, |_, window, cx| {
        window.render_frame(cx);
        window.click("entry-row-0", cx);
        window.press("ctrl-o", cx);
    })
    .unwrap();
    assert!(cx.did_prompt_for_paths());
    cx.simulate_path_prompt_response(|options| {
        assert!(options.files);
        assert!(!options.directories);
        None
    });
    cx.run_until_parked();

    let export_prompted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let prompted_for_export = export_prompted.clone();
    cx.update_window(window_handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.find("import-path").visible());
        window.press("escape", cx);
        window.render_frame(cx);
        assert!(window.try_find("import-path").is_none());
        window.press("ctrl-e", cx);
    })
    .unwrap();
    cx.simulate_path_prompt_response(move |options| {
        assert!(!options.files);
        assert!(options.directories);
        prompted_for_export.store(true, std::sync::atomic::Ordering::SeqCst);
        None
    });
    cx.run_until_parked();
    assert!(export_prompted.load(std::sync::atomic::Ordering::SeqCst));
}

#[test]
fn detail_sections_collapse_and_header_stays_fixed_while_scrolling() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let mut report = fixture_report();
    for index in 0..12 {
        report.facts.push(Fact {
            id: format!("F9{index:02}"),
            entry_id: Some("E0001".into()),
            kind: "test.extra".into(),
            summary: format!("extra fact {index}"),
            evidence: "fixture extra evidence".into(),
            data: json!({}),
        });
    }
    report.refresh_summary();
    let (handle, _) = open_root_window(&mut cx, report);
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.find("detail-E0001-finding-0-summary").visible());
        assert!(window.try_find("facts-collapsed").is_some());
        assert!(window.try_find("detail-E0001-fact-0-summary").is_none());
        let header_y = window.find("detail-E0001-name").bounds().origin.y;

        window.click("toggle-findings", cx);
        window.render_frame(cx);
        assert!(window.try_find("detail-E0001-finding-0-summary").is_none());

        window.click("toggle-facts", cx);
        window.render_frame(cx);
        assert!(window.find("detail-E0001-fact-0-summary").visible());
        let fact_y = window.find("detail-E0001-fact-0-summary").bounds().origin.y;
        window.scroll(
            "detail-scroll",
            gpui_kit::ScrollDelta::Pixels(gpui_kit::point(px(0.), px(-400.))),
            cx,
        );
        window.render_frame(cx);
        assert!(
            window.find("detail-E0001-fact-0-summary").bounds().origin.y < fact_y,
            "the detail body must scroll independently"
        );
        assert_eq!(
            window.find("detail-E0001-name").bounds().origin.y,
            header_y,
            "the detail title and metadata must stay fixed while the body scrolls"
        );
    })
    .unwrap();
}

#[test]
fn long_commands_expand_but_copy_remains_complete() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let mut report = fixture_report();
    let long_command = format!("C:\\Tools\\demo.exe {}", "argument ".repeat(80));
    report.entries[0].launch.command_line = long_command.clone();
    report.refresh_summary();
    let (handle, _) = open_root_window(&mut cx, report);
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.find("toggle-command").visible());
        let collapsed_height = window
            .find("copy-detail-E0001-command-value-box")
            .bounds()
            .size
            .height;
        window.click("toggle-command", cx);
        window.render_frame(cx);
        let expanded_height = window
            .find("copy-detail-E0001-command-value-box")
            .bounds()
            .size
            .height;
        assert!(
            expanded_height > collapsed_height,
            "expanding a long command must reveal the full wrapped command"
        );
        window.click("copy-detail-E0001-command", cx);
        assert_eq!(
            cx.read_from_clipboard()
                .and_then(|item| item.text())
                .as_deref(),
            Some(long_command.as_str()),
            "copying must use the full command even when the preview is collapsed"
        );
    })
    .unwrap();
}

#[test]
fn ai_panel_overlays_instead_of_resizing_the_detail_pane() {
    let mut cx = test_context();
    cx.update(gpui_kit::init);
    let (handle, app) = open_root_window(&mut cx, fixture_report());
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let detail_before = window.find("detail-scroll").bounds();
        let row_before = window.find("entry-row-0").bounds();
        window.click("toggle-ai", cx);
        window.render_frame(cx);
        assert!(app.read(cx).ai_is_open());
        assert!(window.find("ai-overlay").visible());
        assert_eq!(
            window.find("detail-scroll").bounds().size.width,
            detail_before.size.width
        );
        assert_eq!(
            window.find("entry-row-0").bounds().size.width,
            row_before.size.width
        );
        window.click("entry-row-0", cx);
        window.press("escape", cx);
        window.render_frame(cx);
        assert!(!app.read(cx).ai_is_open());
    })
    .unwrap();
}
