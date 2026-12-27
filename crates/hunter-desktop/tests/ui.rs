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
