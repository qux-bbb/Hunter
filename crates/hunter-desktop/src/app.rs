use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use gpui_kit::base::SelectableText;
use gpui_kit::component::Sizable as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::clipboard::Clipboard;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::spinner::Spinner;
use gpui_kit::component::theme::ActiveTheme as _;
use gpui_kit::*;
use hunter_ai::{Advice, ContextPack, ContextSelection, Privacy, ProviderConfig};
use hunter_core::{CoverageStatus, ScanOptions, ScanReport, Severity, util::sanitize_text};

use crate::elevation::{self, ScanRequest};
use crate::view_model::{
    CategoryFilter, DetailView, EntryRow, ScopeFilter, SourceFilter, build_rows, detail_for,
    initial_selection, report_markdown,
};

const COMMAND_PREVIEW_CHARS: usize = 240;

#[cfg(windows)]
const SCAN_ADMIN_HINT: &str = "扫描需要管理员权限";
#[cfg(windows)]
const INITIAL_SCAN_MESSAGE: &str = "尚未扫描。本机扫描需要管理员权限；点击「开始扫描」并确认 UAC 后，将以管理员身份只读检查启动配置。";
#[cfg(windows)]
const LIST_EMPTY_SCAN_PROMPT: &str =
    "尚未扫描。扫描需要管理员权限；点击右上角「开始扫描」并确认 UAC。";
#[cfg(windows)]
const DETAIL_EMPTY_SCAN_PROMPT: &str = "尚未扫描。本机扫描需要管理员权限；点击右上角「开始扫描」并确认 UAC 后，将以管理员身份只读检查本机自启动项。";
#[cfg(windows)]
const SCANNING_MESSAGE: &str =
    "正在以管理员权限只读扫描启动配置和引用文件；不会运行、删除或修改任何启动项。";

#[cfg(not(windows))]
const INITIAL_SCAN_MESSAGE: &str = "尚未扫描。点击「开始扫描」按需检查本机启动配置；不会自动读取。";
#[cfg(not(windows))]
const LIST_EMPTY_SCAN_PROMPT: &str = "尚未扫描。点击「开始扫描」按需检查本机自启动项。";
#[cfg(not(windows))]
const DETAIL_EMPTY_SCAN_PROMPT: &str =
    "尚未扫描。点击右上角「开始扫描」检查本机自启动项；不会读取或修改任何配置，直到你主动开始。";
#[cfg(not(windows))]
const SCANNING_MESSAGE: &str = "正在只读扫描启动配置和引用文件；不会运行、删除或修改任何启动项。";

#[derive(Clone, Copy)]
struct Palette {
    bg: Rgba,
    panel: Rgba,
    panel_alt: Rgba,
    border: Rgba,
    text: Rgba,
    muted: Rgba,
    accent: Rgba,
    accent_soft: Rgba,
    high_bg: Rgba,
    high_fg: Rgba,
    medium_bg: Rgba,
    medium_fg: Rgba,
    low_bg: Rgba,
    low_fg: Rgba,
    info_bg: Rgba,
    info_fg: Rgba,
    warn_bg: Rgba,
    warn_fg: Rgba,
}

impl Palette {
    fn new(dark: bool) -> Self {
        if dark {
            Self {
                bg: rgb(0x0b1220),
                panel: rgb(0x111827),
                panel_alt: rgb(0x172033),
                border: rgb(0x263244),
                text: rgb(0xe5edf7),
                muted: rgb(0x91a1b7),
                accent: rgb(0x7dd3fc),
                accent_soft: rgb(0x0c4a6e),
                high_bg: rgb(0x7f1d1d),
                high_fg: rgb(0xfee2e2),
                medium_bg: rgb(0x78350f),
                medium_fg: rgb(0xfef3c7),
                low_bg: rgb(0x1e3a5f),
                low_fg: rgb(0xdbeafe),
                info_bg: rgb(0x273244),
                info_fg: rgb(0xcbd5e1),
                warn_bg: rgb(0x713f12),
                warn_fg: rgb(0xfef3c7),
            }
        } else {
            Self {
                bg: rgb(0xf3f5f9),
                panel: rgb(0xffffff),
                panel_alt: rgb(0xf8fafc),
                border: rgb(0xdbe2ec),
                text: rgb(0x172033),
                muted: rgb(0x5c6b80),
                accent: rgb(0x0369a1),
                accent_soft: rgb(0xe0f2fe),
                high_bg: rgb(0xfee2e2),
                high_fg: rgb(0xb91c1c),
                medium_bg: rgb(0xfef3c7),
                medium_fg: rgb(0x92400e),
                low_bg: rgb(0xdbeafe),
                low_fg: rgb(0x1e40af),
                info_bg: rgb(0xe2e8f0),
                info_fg: rgb(0x334155),
                warn_bg: rgb(0xfef3c7),
                warn_fg: rgb(0x92400e),
            }
        }
    }
}

fn clean(value: &str) -> SharedString {
    sanitize_text(value).into()
}

fn one_line(value: &str) -> SharedString {
    sanitize_text(value).replace(['\r', '\n', '\t'], " ").into()
}

fn shorten(value: &str, limit: usize) -> String {
    let clean = one_line(value).to_string();
    if clean.chars().count() > limit {
        format!("{}…", clean.chars().take(limit).collect::<String>())
    } else {
        clean
    }
}

fn embedded_icon() -> Arc<Image> {
    static ICON: OnceLock<Arc<Image>> = OnceLock::new();
    ICON.get_or_init(|| {
        Arc::new(Image::from_bytes(
            ImageFormat::Png,
            include_bytes!("../../../assets/hunter-64.png").to_vec(),
        ))
    })
    .clone()
}

fn badge(text: &str, bg: Rgba, fg: Rgba) -> Div {
    div()
        .flex_none()
        .rounded_md()
        .bg(bg)
        .text_color(fg)
        .text_xs()
        .px_2()
        .py_1()
        .child(SharedString::from(text.to_string()))
}

fn severity_badge(severity: Severity, p: Palette) -> Div {
    let (bg, fg) = severity_colors(severity, p);
    badge(severity.label(), bg, fg)
}

fn severity_colors(severity: Severity, p: Palette) -> (Rgba, Rgba) {
    match severity {
        Severity::High => (p.high_bg, p.high_fg),
        Severity::Medium => (p.medium_bg, p.medium_fg),
        Severity::Low => (p.low_bg, p.low_fg),
        Severity::Info => (p.info_bg, p.info_fg),
    }
}

fn selectable_severity_badge(severity: Severity, id: String, p: Palette) -> Div {
    let (bg, fg) = severity_colors(severity, p);
    div()
        .flex_none()
        .rounded_md()
        .bg(bg)
        .text_color(fg)
        .text_xs()
        .px_2()
        .py_1()
        .child(SelectableText::new(id, severity.label()))
}

#[derive(Debug, Clone)]
enum ScanState {
    Idle,
    Scanning,
    Ready,
    Cancelled,
}

#[derive(Debug, Clone)]
enum AiStatus {
    Idle,
    Thinking,
    Done,
    Cancelled,
    Error(String),
}

pub struct HunterApp {
    report: Option<ScanReport>,
    app_focus: FocusHandle,
    detail_focus: FocusHandle,
    ai_focus: FocusHandle,
    list_scroll: UniformListScrollHandle,
    scan_state: ScanState,
    scan_generation: u64,
    scan_cancel: Arc<AtomicBool>,
    selected: Option<String>,
    category: CategoryFilter,
    source_filter: SourceFilter,
    scope_filter: ScopeFilter,
    search: Entity<InputState>,
    import_path: Entity<InputState>,
    last_report_path: Option<PathBuf>,
    last_export_dir: Option<PathBuf>,
    coverage_expanded: bool,
    findings_expanded: bool,
    facts_expanded: bool,
    command_expanded: bool,
    show_import: bool,
    ai_open: bool,
    endpoint_input: Entity<InputState>,
    model_input: Entity<InputState>,
    key_input: Entity<InputState>,
    question_input: Entity<InputState>,
    privacy: Privacy,
    ai_preview: Option<ContextPack>,
    ai_generation: u64,
    ai_cancel: Arc<AtomicBool>,
    ai_status: AiStatus,
    ai_advice: Option<Advice>,
    message: String,
    subscriptions: Vec<Subscription>,
}

impl HunterApp {
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        initial_report: Option<ScanReport>,
    ) -> Self {
        let mut app = Self {
            report: None,
            app_focus: cx.focus_handle(),
            detail_focus: cx.focus_handle(),
            ai_focus: cx.focus_handle(),
            list_scroll: UniformListScrollHandle::new(),
            scan_state: ScanState::Idle,
            scan_generation: 0,
            scan_cancel: Arc::new(AtomicBool::new(false)),
            selected: None,
            category: CategoryFilter::All,
            source_filter: SourceFilter::All,
            scope_filter: ScopeFilter::All,
            search: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("搜索名称、路径、命令、规则或编号（Ctrl+F）")
            }),
            import_path: cx
                .new(|cx| InputState::new(window, cx).placeholder("要打开的 Hunter JSON 报告路径")),
            last_report_path: None,
            last_export_dir: None,
            coverage_expanded: false,
            findings_expanded: true,
            facts_expanded: false,
            command_expanded: false,
            show_import: false,
            ai_open: false,
            endpoint_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("https://api.example.test/v1 或本机端点")
                    .default_value(std::env::var("HUNTER_AI_ENDPOINT").unwrap_or_default())
            }),
            model_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("模型名称")
                    .default_value(std::env::var("HUNTER_AI_MODEL").unwrap_or_default())
            }),
            key_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("API 密钥（只保留在当前窗口内存中）")
                    .masked(true)
                    .default_value(std::env::var("HUNTER_AI_API_KEY").unwrap_or_default())
            }),
            question_input: cx.new(|cx| {
                InputState::new(window, cx).placeholder("例如：这些线索里最应先核对什么？")
            }),
            privacy: Privacy::Standard,
            ai_preview: None,
            ai_generation: 0,
            ai_cancel: Arc::new(AtomicBool::new(false)),
            ai_status: AiStatus::Idle,
            ai_advice: None,
            message: INITIAL_SCAN_MESSAGE.into(),
            subscriptions: Vec::new(),
        };
        let inputs = [
            app.search.clone(),
            app.import_path.clone(),
            app.endpoint_input.clone(),
            app.model_input.clone(),
            app.key_input.clone(),
            app.question_input.clone(),
        ];
        for input in inputs {
            app.subscriptions.push(cx.subscribe(
                &input,
                |this: &mut Self, _state, event: &InputEvent, cx| {
                    if matches!(event, InputEvent::Change) {
                        let ai_input = _state == this.endpoint_input
                            || _state == this.model_input
                            || _state == this.key_input
                            || _state == this.question_input;
                        if ai_input {
                            if matches!(this.ai_status, AiStatus::Thinking) {
                                this.ai_cancel.store(true, Ordering::SeqCst);
                                this.ai_generation = this.ai_generation.wrapping_add(1);
                            }
                            if !matches!(this.ai_status, AiStatus::Idle) {
                                this.ai_status = AiStatus::Idle;
                            }
                            this.ai_advice = None;
                            if _state == this.endpoint_input {
                                this.ai_preview = None;
                            }
                        }
                        cx.notify();
                    }
                },
            ));
        }
        if let Some(report) = initial_report {
            app.selected = initial_selection(&report);
            app.report = Some(report);
            app.scan_state = ScanState::Ready;
            app.message = "已打开本地报告。内容是当时扫描的快照；重新扫描才会读取当前系统。".into();
        }
        window.focus(&app.app_focus, cx);
        app
    }

    fn request_scan(&mut self, cx: &mut Context<Self>) {
        self.scan_generation = self.scan_generation.wrapping_add(1);
        let generation = self.scan_generation;
        self.scan_cancel.store(true, Ordering::SeqCst);
        let cancel = Arc::new(AtomicBool::new(false));
        self.scan_cancel = cancel.clone();
        self.scan_state = ScanState::Scanning;
        self.message = SCANNING_MESSAGE.into();
        self.ai_preview = None;
        cx.notify();
        let options = ScanOptions::default();
        let cancel_for_task = cancel.clone();
        let task = cx.background_spawn(async move {
            let report = hunter_core::scan(&options);
            (report, cancel_for_task.load(Ordering::SeqCst))
        });
        cx.spawn(async move |this, cx| {
            let (report, was_cancelled) = task.await;
            let _ = this.update(cx, |this, cx| {
                if this.scan_generation != generation {
                    return;
                }
                if was_cancelled || this.scan_cancel.load(Ordering::SeqCst) {
                    return;
                }
                this.selected = initial_selection(&report);
                this.report = Some(report);
                this.last_report_path = None;
                this.coverage_expanded = false;
                this.findings_expanded = true;
                this.facts_expanded = false;
                this.command_expanded = false;
                this.scan_state = ScanState::Ready;
                this.message = format!(
                    "扫描完成：{} 个启动项。只读检查，未改动系统。",
                    this.report.as_ref().map(|r| r.summary.entries).unwrap_or(0)
                );
                this.ai_preview = None;
                cx.notify();
            });
        })
        .detach();
    }

    fn on_rescan(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        self.begin_rescan(cx);
    }

    fn begin_rescan(&mut self, cx: &mut Context<Self>) {
        if matches!(self.scan_state, ScanState::Scanning) {
            return;
        }
        match elevation::prepare_scan() {
            ScanRequest::RunHere => self.request_scan(cx),
            ScanRequest::Relaunched => cx.quit(),
            ScanRequest::Cancelled => {
                self.message = "已取消管理员授权，未执行扫描。再次点击原扫描按钮可重新请求；也可以右键以管理员身份运行 Hunter。".into();
                cx.notify();
            }
            ScanRequest::Failed(error) => {
                self.message = format!(
                    "无法请求管理员权限：{error}。可以再次点击原扫描按钮重试，或右键以管理员身份运行 Hunter。"
                );
                cx.notify();
            }
        }
    }

    fn on_detail_mouse_down(
        &mut self,
        _: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // Focusing the detail pane puts keyboard events in the Root key
        // context so the built-in Ctrl+C action can copy the active selection.
        window.focus(&self.detail_focus, cx);
    }

    fn on_ai_mouse_down(
        &mut self,
        _: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.focus(&self.ai_focus, cx);
    }

    fn on_cancel_scan(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        if !matches!(self.scan_state, ScanState::Scanning) {
            return;
        }
        self.scan_generation = self.scan_generation.wrapping_add(1);
        self.scan_cancel.store(true, Ordering::SeqCst);
        self.scan_state = ScanState::Cancelled;
        self.message = "已取消本次扫描。后台任务可能短暂收尾，但旧结果不会写入界面。".into();
        cx.notify();
    }

    fn select_category(&mut self, category: CategoryFilter, cx: &mut Context<Self>) {
        self.category = category;
        self.ai_preview = None;
        cx.notify();
    }

    fn select_entry(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        self.selected = Some(id);
        self.ai_preview = None;
        self.command_expanded = false;
        self.facts_expanded = false;
        self.findings_expanded = true;
        window.focus(&self.app_focus, cx);
        cx.notify();
    }

    fn on_toggle_coverage(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        self.coverage_expanded = !self.coverage_expanded;
        cx.notify();
    }

    fn on_toggle_findings(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        self.findings_expanded = !self.findings_expanded;
        cx.notify();
    }

    fn on_toggle_facts(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        self.facts_expanded = !self.facts_expanded;
        cx.notify();
    }

    fn on_toggle_command(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        self.command_expanded = !self.command_expanded;
        cx.notify();
    }

    fn any_text_input_focused(&self, window: &Window, cx: &App) -> bool {
        [
            &self.search,
            &self.import_path,
            &self.endpoint_input,
            &self.model_input,
            &self.key_input,
            &self.question_input,
        ]
        .into_iter()
        .any(|input| {
            input
                .read(cx)
                .presentation()
                .focus_handle()
                .is_focused(window)
        })
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let keystroke = &event.keystroke;
        let key = keystroke.key.to_ascii_lowercase();
        let primary = keystroke.modifiers.control || keystroke.modifiers.platform;
        let plain_modifiers = !keystroke.modifiers.control
            && !keystroke.modifiers.platform
            && !keystroke.modifiers.alt;

        if primary && !keystroke.modifiers.alt {
            if key == "f" {
                self.search.update(cx, |state, cx| state.focus(window, cx));
                window.prevent_default();
                cx.stop_propagation();
                return;
            }
            if !event.is_held {
                match key.as_str() {
                    "o" => {
                        self.begin_open_report_picker(cx);
                        window.prevent_default();
                        cx.stop_propagation();
                        return;
                    }
                    "e" => {
                        self.begin_export(cx);
                        window.prevent_default();
                        cx.stop_propagation();
                        return;
                    }
                    "r" => {
                        self.begin_rescan(cx);
                        window.prevent_default();
                        cx.stop_propagation();
                        return;
                    }
                    _ => {}
                }
            }
        }

        if key == "f5" && plain_modifiers {
            if !event.is_held {
                self.begin_rescan(cx);
                window.prevent_default();
                cx.stop_propagation();
            }
            return;
        }

        if key == "escape" && plain_modifiers && !keystroke.modifiers.shift {
            if self.ai_open {
                self.ai_open = false;
                window.focus(&self.app_focus, cx);
                cx.notify();
                window.prevent_default();
                cx.stop_propagation();
            } else if self.show_import {
                self.show_import = false;
                window.focus(&self.app_focus, cx);
                cx.notify();
                window.prevent_default();
                cx.stop_propagation();
            } else if !self.search.read(cx).value().is_empty() {
                self.search
                    .update(cx, |state, cx| state.set_value("", window, cx));
                window.focus(&self.app_focus, cx);
                cx.notify();
                window.prevent_default();
                cx.stop_propagation();
            }
            return;
        }

        if !matches!(key.as_str(), "up" | "down")
            || !plain_modifiers
            || keystroke.modifiers.shift
            || self.any_text_input_focused(window, cx)
        {
            return;
        }
        let query = self.search.read(cx).value().to_string();
        let rows = self
            .report
            .as_ref()
            .map(|report| {
                build_rows(
                    report,
                    self.category,
                    self.source_filter,
                    self.scope_filter,
                    &query,
                )
            })
            .unwrap_or_default();
        if rows.is_empty() {
            return;
        }
        let current = self
            .selected
            .as_deref()
            .and_then(|selected| rows.iter().position(|row| row.id == selected));
        let next = match (key.as_str(), current) {
            ("down", Some(index)) if index + 1 < rows.len() => Some(index + 1),
            ("down", None) => Some(0),
            ("up", Some(index)) if index > 0 => Some(index - 1),
            ("up", None) => Some(rows.len() - 1),
            _ => None,
        };
        if let Some(next) = next {
            let id = rows[next].id.clone();
            self.select_entry(id, window, cx);
            self.list_scroll
                .scroll_to_item(next, ScrollStrategy::Nearest);
        }
        window.prevent_default();
        cx.stop_propagation();
    }

    fn select_source(&mut self, source: SourceFilter, cx: &mut Context<Self>) {
        self.source_filter = source;
        self.ai_preview = None;
        cx.notify();
    }

    fn select_scope(&mut self, scope: ScopeFilter, cx: &mut Context<Self>) {
        self.scope_filter = scope;
        self.ai_preview = None;
        cx.notify();
    }

    fn on_toggle_import(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        if self.show_import {
            self.show_import = false;
            cx.notify();
            return;
        }
        self.begin_open_report_picker(cx);
    }

    fn begin_open_report_picker(&mut self, cx: &mut Context<Self>) {
        self.show_import = true;
        cx.notify();
        self.prompt_open_report(cx);
    }

    fn on_choose_report(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        self.begin_open_report_picker(cx);
    }

    fn prompt_open_report(&mut self, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("选择 Hunter JSON 报告")),
        });
        cx.spawn(async move |this, cx| match receiver.await {
            Ok(Ok(Some(paths))) => {
                if let Some(path) = paths.into_iter().next() {
                    let _ = this.update(cx, |this, cx| this.open_report(path, cx));
                }
            }
            Ok(Ok(None)) => {
                let _ = this.update(cx, |this, cx| {
                    if this.show_import {
                        this.message =
                            "未选择报告文件；可在当前栏手动填写路径，或点击「选择报告文件…」再次选择。"
                                .into();
                        cx.notify();
                    }
                });
            }
            Ok(Err(error)) => {
                let _ = this.update(cx, |this, cx| {
                    this.show_import = true;
                    this.message = format!(
                        "无法打开文件选择对话框：{error}。可在当前栏手动填写报告路径。"
                    );
                    cx.notify();
                });
            }
            Err(_) => {
                let _ = this.update(cx, |this, cx| {
                    this.show_import = true;
                    this.message = "文件选择对话框未返回结果；可手动填写报告路径。".into();
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn on_open_report(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        let path = self.import_path.read(cx).value().to_string();
        self.open_report(PathBuf::from(path.trim()), cx);
    }

    fn open_report(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        match fs::read_to_string(&path)
            .map_err(|error| format!("无法读取 {}：{error}", path.display()))
            .and_then(|text| {
                serde_json::from_str::<ScanReport>(&text)
                    .map_err(|error| format!("{}：不是有效的 Hunter 报告：{error}", path.display()))
            }) {
            Ok(report) if report.schema_version > hunter_core::REPORT_SCHEMA_VERSION => {
                self.message = format!(
                    "报告格式版本 {} 高于当前支持的版本 {}，请使用更新版本的 Hunter。",
                    report.schema_version,
                    hunter_core::REPORT_SCHEMA_VERSION
                );
                cx.notify();
            }
            Ok(report) => {
                self.scan_generation = self.scan_generation.wrapping_add(1);
                self.scan_cancel.store(true, Ordering::SeqCst);
                self.selected = initial_selection(&report);
                self.report = Some(report);
                self.scan_state = ScanState::Ready;
                self.category = CategoryFilter::All;
                self.source_filter = SourceFilter::All;
                self.scope_filter = ScopeFilter::All;
                self.ai_preview = None;
                self.ai_advice = None;
                self.ai_status = AiStatus::Idle;
                self.show_import = false;
                self.last_report_path =
                    Some(std::path::absolute(&path).unwrap_or_else(|_| path.clone()));
                self.coverage_expanded = false;
                self.findings_expanded = true;
                self.facts_expanded = false;
                self.command_expanded = false;
                self.message = format!(
                    "已打开报告 {}。它是本地快照，不会随系统变化；重新扫描会读取当前系统。",
                    path.display()
                );
                cx.notify();
            }
            Err(error) => {
                self.message = error;
                cx.notify();
            }
        }
    }

    fn on_export(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        self.begin_export(cx);
    }

    fn begin_export(&mut self, cx: &mut Context<Self>) {
        if self.report.is_none() {
            self.message = "没有可导出的报告。请先扫描或打开报告。".into();
            cx.notify();
            return;
        }
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(SharedString::from("选择报告导出文件夹")),
        });
        cx.spawn(async move |this, cx| match receiver.await {
            Ok(Ok(Some(paths))) => {
                if let Some(directory) = paths.into_iter().next() {
                    let _ = this.update(cx, |this, cx| {
                        let _ = this.export_report_to(&directory, cx);
                    });
                }
            }
            Ok(Ok(None)) => {
                let _ = this.update(cx, |this, cx| {
                    this.message = "未选择导出文件夹，未执行导出。".into();
                    cx.notify();
                });
            }
            Ok(Err(error)) => {
                let _ = this.update(cx, |this, cx| {
                    this.message = format!("无法打开文件夹选择对话框：{error}。");
                    cx.notify();
                });
            }
            Err(_) => {
                let _ = this.update(cx, |this, cx| {
                    this.message = "文件夹选择对话框未返回结果，未执行导出。".into();
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub fn export_report_to(
        &mut self,
        directory: &Path,
        cx: &mut Context<Self>,
    ) -> Result<PathBuf, String> {
        let result = (|| -> Result<(PathBuf, bool), String> {
            let Some(report) = &self.report else {
                return Err("没有可导出的报告。请先扫描或打开报告。".into());
            };
            let requested_directory = std::path::absolute(directory)
                .map_err(|error| format!("无法确定导出目录：{error}"))?;
            fs::create_dir_all(&requested_directory)
                .map_err(|error| format!("无法创建导出目录：{error}"))?;
            let directory = non_overwriting_export_directory(&requested_directory);
            let changed_directory = directory != requested_directory;
            if changed_directory {
                fs::create_dir_all(&directory)
                    .map_err(|error| format!("无法创建导出子目录：{error}"))?;
            }
            let json_path = directory.join("hunter-report.json");
            let md_path = directory.join("hunter-report.md");
            let json = serde_json::to_string_pretty(report)
                .map_err(|error| format!("无法序列化报告：{error}"))?;
            fs::write(&json_path, json)
                .map_err(|error| format!("无法写入 {}：{error}", json_path.display()))?;
            fs::write(&md_path, report_markdown(report))
                .map_err(|error| format!("无法写入 {}：{error}", md_path.display()))?;
            Ok((directory, changed_directory))
        })();
        match result {
            Ok((directory, changed_directory)) => {
                self.last_export_dir = Some(directory.clone());
                self.message = if changed_directory {
                    format!(
                        "目标目录已有同名报告，未覆盖原文件；新报告已导出到 {}。可点击「打开文件夹」直接定位；JSON 含本机路径与命令，请按敏感信息保管。",
                        directory.display()
                    )
                } else {
                    format!(
                        "报告已导出到 {}。可点击「打开文件夹」直接定位；JSON 含本机路径与命令，请按敏感信息保管。",
                        directory.display()
                    )
                };
                cx.notify();
                Ok(directory)
            }
            Err(error) => {
                self.message = error.clone();
                cx.notify();
                Err(error)
            }
        }
    }

    fn on_open_report_folder(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        let Some(parent) = self
            .last_report_path
            .as_ref()
            .and_then(|path| path.parent())
            .map(Path::to_path_buf)
        else {
            self.message = "还没有可打开的报告文件夹。请先打开本地报告。".into();
            cx.notify();
            return;
        };
        self.message = match open_directory(&parent) {
            Ok(()) => format!("已打开报告所在文件夹：{}", parent.display()),
            Err(error) => error,
        };
        cx.notify();
    }

    fn on_dismiss_report_bar(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        self.last_report_path = None;
        cx.notify();
    }

    fn on_open_export_folder(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        let Some(directory) = self.last_export_dir.as_ref() else {
            self.message = "还没有可打开的导出文件夹。请先导出报告。".into();
            cx.notify();
            return;
        };
        self.message = match open_directory(directory) {
            Ok(()) => format!("已打开导出文件夹：{}", directory.display()),
            Err(error) => error,
        };
        cx.notify();
    }

    fn on_dismiss_export_bar(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        self.last_export_dir = None;
        cx.notify();
    }

    fn on_toggle_ai(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        self.ai_open = !self.ai_open;
        cx.notify();
    }

    fn on_toggle_privacy(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        self.privacy = match self.privacy {
            Privacy::Standard => Privacy::Detailed,
            Privacy::Detailed => Privacy::Standard,
        };
        self.ai_preview = None;
        self.message = match self.privacy {
            Privacy::Standard => {
                "AI 隐私模式：隐藏路径中的用户名、主机/账户信息，并移除凭据。".into()
            }
            Privacy::Detailed => "AI 详细模式：保留路径与账户信息，仍移除已识别的凭据。".into(),
        };
        cx.notify();
    }

    fn on_prepare_ai(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        let Some(report) = &self.report else {
            self.message = "没有可提供给 AI 的报告，请先扫描或打开报告。".into();
            cx.notify();
            return;
        };
        let selection = ContextSelection {
            entry_ids: self.selected.clone().into_iter().collect(),
            ..ContextSelection::default()
        };
        let pack = hunter_ai::build_context(report, &selection, self.privacy);
        self.message = format!(
            "发送预览已生成：包含 {} 个启动项、{} 条事实，脱敏 {} 处，省略 {} 个启动项、{} 条事实。还没有联网。",
            pack.included_entry_ids.len(),
            pack.included_fact_ids.len(),
            pack.redactions,
            pack.omitted_entries,
            pack.omitted_facts
        );
        if !matches!(self.ai_status, AiStatus::Thinking) {
            self.ai_status = AiStatus::Idle;
            self.ai_advice = None;
        }
        self.ai_preview = Some(pack);
        cx.notify();
    }

    fn on_send_ai(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        let Some(pack) = self.ai_preview.clone() else {
            self.message = "请先点击“生成发送预览”，核对确切内容后再发送。".into();
            cx.notify();
            return;
        };
        let question = self.question_input.read(cx).value().to_string();
        if question.trim().is_empty() {
            self.message = "请先填写要问 AI 的问题。".into();
            cx.notify();
            return;
        }
        let config = ProviderConfig {
            endpoint: self.endpoint_input.read(cx).value().to_string(),
            model: self.model_input.read(cx).value().to_string(),
            api_key: Some(self.key_input.read(cx).value().to_string()),
            timeout_seconds: 120,
        };
        self.ai_generation = self.ai_generation.wrapping_add(1);
        let generation = self.ai_generation;
        self.ai_cancel.store(true, Ordering::SeqCst);
        let cancel = Arc::new(AtomicBool::new(false));
        self.ai_cancel = cancel.clone();
        self.ai_status = AiStatus::Thinking;
        self.ai_advice = None;
        self.message = "正在等待 AI 服务响应；发送按钮在本次响应结束前不会重复提交。".into();
        cx.notify();
        let cancel_for_task = cancel.clone();
        let task = cx.background_spawn(async move {
            hunter_ai::ask(&config, &pack, &question, &cancel_for_task)
        });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |this, cx| {
                if this.ai_generation != generation {
                    return;
                }
                if this.ai_cancel.load(Ordering::SeqCst) {
                    return;
                }
                match result {
                    Ok(advice) => {
                        this.ai_status = AiStatus::Done;
                        this.message = format!(
                            "AI 已返回建议，引用了 {} 条已提供事实{}{}。它不会修改证据或规则结论。",
                            advice.cited_fact_ids.len(),
                            if advice.unknown_fact_ids.is_empty() {
                                String::new()
                            } else {
                                format!("；另有 {} 个无法核对的引用", advice.unknown_fact_ids.len())
                            },
                            ""
                        );
                        this.ai_advice = Some(advice);
                    }
                    Err(error) => {
                        this.ai_status = AiStatus::Error(error.to_string());
                        this.message = format!("AI 请求失败：{error}。本地扫描和报告不受影响。");
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn on_cancel_ai(&mut self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        if !matches!(self.ai_status, AiStatus::Thinking) {
            return;
        }
        self.ai_generation = self.ai_generation.wrapping_add(1);
        self.ai_cancel.store(true, Ordering::SeqCst);
        self.ai_status = AiStatus::Cancelled;
        self.message = "已取消等待 AI 回复；之后的旧响应不会写入界面。".into();
        cx.notify();
    }

    fn filter_chip(
        group: &'static str,
        key: &'static str,
        label: &'static str,
        active: bool,
        cx: &mut Context<Self>,
        handler: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
    ) -> Button {
        let mut button = Button::new(SharedString::from(format!("chip-{group}-{key}")))
            .label(label)
            .small()
            .on_click(cx.listener(move |this, _, window, cx| handler(this, window, cx)));
        if active {
            button = button.primary();
        } else {
            button = button.ghost();
        }
        button
    }

    pub fn selected_entry(&self) -> Option<&str> {
        self.selected.as_deref()
    }

    pub fn active_category(&self) -> CategoryFilter {
        self.category
    }

    pub fn privacy_mode(&self) -> Privacy {
        self.privacy
    }

    pub fn ai_preview(&self) -> Option<&ContextPack> {
        self.ai_preview.as_ref()
    }

    pub fn ai_is_open(&self) -> bool {
        self.ai_open
    }

    pub fn report(&self) -> Option<&ScanReport> {
        self.report.as_ref()
    }

    pub fn scan_is_idle(&self) -> bool {
        matches!(self.scan_state, ScanState::Idle)
    }
}

impl Render for HunterApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::new(cx.theme().mode.is_dark());
        let query = self.search.read(cx).value().to_string();
        let rows: Vec<EntryRow> = self
            .report
            .as_ref()
            .map(|report| {
                build_rows(
                    report,
                    self.category,
                    self.source_filter,
                    self.scope_filter,
                    &query,
                )
            })
            .unwrap_or_default();
        let previous_selection = self.selected.clone();
        let _ = ensure_visible_selection(&mut self.selected, &rows);
        if previous_selection != self.selected {
            self.ai_preview = None;
            self.command_expanded = false;
            self.facts_expanded = false;
            self.findings_expanded = true;
        }
        let detail: Option<DetailView> = self.report.as_ref().and_then(|report| {
            self.selected
                .as_deref()
                .and_then(|id| detail_for(report, id))
        });

        let mut root = div()
            .id("hunter-root")
            .track_focus(&self.app_focus)
            .on_key_down(cx.listener(Self::on_key_down))
            .size_full()
            .flex()
            .flex_col()
            .bg(p.bg)
            .text_color(p.text)
            .text_sm()
            .child(self.render_header(cx, p));

        if matches!(self.scan_state, ScanState::Scanning) {
            root = root.child(self.render_scanning_banner(p));
        }
        if let Some(report_path) = &self.last_report_path {
            root = root.child(self.render_report_bar(report_path, cx, p));
        }
        if let Some(directory) = &self.last_export_dir {
            root = root.child(self.render_export_bar(directory, cx, p));
        }
        if let Some(report) = &self.report {
            root = root.child(self.render_stats(report, cx, p));
        }
        root = root.child(self.render_filters(cx, p));
        if self.show_import {
            root = root.child(self.render_import_bar(cx, p));
        }

        let list = self.render_list(cx, p, rows);
        let has_report = self.report.is_some();
        let detail = self.render_detail(detail, has_report, p, cx);
        let mut body = div()
            .id("main-body")
            .flex_1()
            .min_h(px(0.))
            .w_full()
            .flex()
            .relative()
            .role(Role::Group)
            .aria_label("main-body")
            .child(list)
            .child(div().w(px(1.)).h_full().bg(p.border))
            .child(detail);
        if self.ai_open {
            body = body.child(
                div()
                    .id("ai-overlay")
                    .test_support()
                    .absolute()
                    .top_0()
                    .right_0()
                    .w(px(390.))
                    .h_full()
                    .occlude()
                    .border_l_1()
                    .border_color(p.border)
                    .child(self.render_ai_panel(cx, p)),
            );
        }
        root = root.child(body);
        root = root.child(self.render_status_bar(p));
        root
    }
}

impl HunterApp {
    fn render_report_bar(&self, report_path: &Path, cx: &mut Context<Self>, p: Palette) -> Div {
        let mono = cx.theme().mono_font_family.clone();
        div()
            .mx_5()
            .mb_1()
            .px_3()
            .py_2()
            .rounded_lg()
            .bg(p.panel_alt)
            .border_1()
            .border_color(p.border)
            .flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .text_xs()
                    .text_color(p.muted)
                    .flex_none()
                    .child("当前报告"),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .text_xs()
                    .text_color(p.text)
                    .font_family(mono)
                    .truncate()
                    .child(SharedString::from(report_path.display().to_string())),
            )
            .child(
                Button::new("open-report-folder")
                    .primary()
                    .small()
                    .label("打开所在文件夹")
                    .on_click(cx.listener(Self::on_open_report_folder)),
            )
            .child(
                Button::new("dismiss-report-bar")
                    .ghost()
                    .small()
                    .label("关闭")
                    .on_click(cx.listener(Self::on_dismiss_report_bar)),
            )
    }

    fn render_export_bar(&self, directory: &Path, cx: &mut Context<Self>, p: Palette) -> Div {
        let mono = cx.theme().mono_font_family.clone();
        div()
            .mx_5()
            .mb_1()
            .px_3()
            .py_2()
            .rounded_lg()
            .bg(p.panel_alt)
            .border_1()
            .border_color(p.border)
            .flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .text_xs()
                    .text_color(p.muted)
                    .flex_none()
                    .child("最近导出"),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .text_xs()
                    .text_color(p.text)
                    .font_family(mono)
                    .truncate()
                    .child(SharedString::from(directory.display().to_string())),
            )
            .child(
                Button::new("open-export-folder")
                    .primary()
                    .small()
                    .label("打开文件夹")
                    .on_click(cx.listener(Self::on_open_export_folder)),
            )
            .child(
                Button::new("dismiss-export-bar")
                    .ghost()
                    .small()
                    .label("关闭")
                    .on_click(cx.listener(Self::on_dismiss_export_bar)),
            )
    }

    fn render_scanning_banner(&self, p: Palette) -> impl IntoElement {
        div()
            .id("scan-progress")
            .test_support()
            .w_full()
            .px_5()
            .py_1()
            .flex()
            .items_center()
            .gap_3()
            .bg(p.accent_soft)
            .border_b_1()
            .border_color(p.border)
            .child(Spinner::new().color(p.accent.into()))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.text)
                            .child("正在扫描本机启动项…"),
                    )
                    .child(div().text_xs().text_color(p.muted).child(
                        "正在读取启动配置、计划任务和引用文件；可点击右上角「取消扫描」停止。",
                    )),
            )
    }

    fn render_header(&self, cx: &mut Context<Self>, p: Palette) -> Div {
        let scanning = matches!(self.scan_state, ScanState::Scanning);
        let mut identity = div()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_xl()
                    .font_weight(FontWeight::BOLD)
                    .child("Hunter"),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(p.muted)
                    .child("跨平台只读自启动排查 · 线索不是结论，覆盖缺口不能被忽略"),
            );
        if let Some(report) = &self.report {
            identity = identity.child(div().text_xs().text_color(p.muted).child(
                SharedString::from(format!(
                    "{} · 规则集 {} · 报告格式 v{}",
                    report.platform, report.ruleset_version, report.schema_version
                )),
            ));
        }
        let left = div()
            .flex()
            .items_center()
            .gap_2()
            .child(img(embedded_icon()).size(px(44.)).flex_none())
            .child(identity);
        let mut actions = div().flex().items_center().gap_1();
        #[cfg(windows)]
        {
            actions = actions.child(
                div()
                    .id("scan-admin-hint")
                    .test_support()
                    .text_xs()
                    .text_color(p.accent)
                    .child(SCAN_ADMIN_HINT),
            );
        }
        actions = actions.child(
            Button::new(if self.report.is_some() {
                "rescan"
            } else {
                "start-scan"
            })
            .primary()
            .small()
            .loading(scanning)
            .label(if scanning {
                "扫描中…"
            } else if self.report.is_some() {
                "重新扫描"
            } else {
                "开始扫描"
            })
            .tooltip("扫描当前系统（重新扫描时使用 F5 / Ctrl+R）")
            .on_click(cx.listener(Self::on_rescan)),
        );
        if scanning {
            actions = actions.child(
                Button::new("cancel-scan")
                    .small()
                    .label("取消扫描")
                    .on_click(cx.listener(Self::on_cancel_scan)),
            );
        }
        actions = actions
            .child(
                Button::new("open-report")
                    .ghost()
                    .small()
                    .label("打开报告")
                    .tooltip("打开已有 Hunter JSON 报告（Ctrl+O）")
                    .on_click(cx.listener(Self::on_toggle_import)),
            )
            .child(
                Button::new("export")
                    .ghost()
                    .small()
                    .label("导出")
                    .tooltip("导出 JSON 与 Markdown（Ctrl+E）")
                    .on_click(cx.listener(Self::on_export)),
            )
            .child(
                Button::new("toggle-ai")
                    .ghost()
                    .small()
                    .label(if self.ai_open {
                        "收起 AI"
                    } else {
                        "AI 助手"
                    })
                    .tooltip("AI 助手覆盖在详情右侧，不挤压列表；内容不会自动发送")
                    .on_click(cx.listener(Self::on_toggle_ai)),
            );
        div()
            .w_full()
            .px_5()
            .py_2()
            .flex()
            .items_center()
            .justify_between()
            .gap_4()
            .bg(p.panel)
            .border_b_1()
            .border_color(p.border)
            .child(left)
            .child(actions)
    }

    fn stat(
        &self,
        label: &'static str,
        value: usize,
        accent: Rgba,
        p: Palette,
        filter: Option<CategoryFilter>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let card = div()
            .flex_1()
            .min_w(px(0.))
            .p_2()
            .rounded_lg()
            .border_1()
            .border_color(p.border)
            .bg(p.panel)
            .flex()
            .flex_col()
            .gap_1()
            .child(div().text_xs().text_color(p.muted).child(label))
            .child(
                div()
                    .text_lg()
                    .font_weight(FontWeight::BOLD)
                    .text_color(accent)
                    .child(SharedString::from(value.to_string())),
            );
        if let Some(filter) = filter {
            return card
                .id(SharedString::from(format!("stat-{}", filter.key())))
                .test_support()
                .role(Role::Button)
                .aria_label(SharedString::from(format!("按{label}筛选")))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.select_category(filter, cx);
                    window.focus(&this.app_focus, cx);
                }))
                .into_any_element();
        }
        card.into_any_element()
    }

    fn render_stats(&self, report: &ScanReport, cx: &mut Context<Self>, p: Palette) -> Div {
        let high = report
            .findings
            .iter()
            .filter(|finding| finding.severity == Severity::High)
            .count();
        let medium = report
            .findings
            .iter()
            .filter(|finding| finding.severity == Severity::Medium)
            .count();
        let low = report
            .findings
            .iter()
            .filter(|finding| finding.severity == Severity::Low)
            .count();
        let gaps: Vec<_> = report
            .coverage
            .iter()
            .filter(|coverage| coverage.status != CoverageStatus::Complete)
            .collect();
        let mut row = div()
            .w_full()
            .px_5()
            .pt_2()
            .flex()
            .gap_2()
            .child(self.stat(
                "启动项",
                report.summary.entries,
                p.text,
                p,
                Some(CategoryFilter::All),
                cx,
            ))
            .child(self.stat(
                "高优先级",
                high,
                if high > 0 { p.high_fg } else { p.muted },
                p,
                Some(CategoryFilter::High),
                cx,
            ))
            .child(self.stat(
                "中优先级",
                medium,
                if medium > 0 { p.medium_fg } else { p.muted },
                p,
                Some(CategoryFilter::Medium),
                cx,
            ))
            .child(self.stat(
                "低优先级",
                low,
                if low > 0 { p.low_fg } else { p.muted },
                p,
                Some(CategoryFilter::Low),
                cx,
            ))
            .child(self.stat(
                "覆盖缺口",
                gaps.len(),
                if gaps.is_empty() {
                    p.muted
                } else {
                    p.medium_fg
                },
                p,
                None,
                cx,
            ));
        if report.platform.eq_ignore_ascii_case("windows") {
            row = row.child(self.stat(
                "Windows 根目录非系统程序",
                report.summary.windows_dir_entries,
                p.accent,
                p,
                Some(CategoryFilter::WindowsDir),
                cx,
            ));
        }
        let mut content = div().flex().flex_col().child(row);
        if !gaps.is_empty() {
            let note = gaps
                .iter()
                .take(2)
                .map(|coverage| {
                    format!(
                        "{} {}：{}",
                        coverage.status.label(),
                        coverage.source,
                        shorten(&coverage.note, 105)
                    )
                })
                .collect::<Vec<_>>()
                .join("  •  ");
            let mut banner = div()
                .mx_5()
                .mt_1()
                .px_3()
                .py_1()
                .rounded_md()
                .bg(p.warn_bg)
                .text_color(p.warn_fg)
                .text_xs()
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .child(SharedString::from(format!(
                                    "覆盖不完整：{note}{}",
                                    if gaps.len() > 2 {
                                        "（还有更多来源，详见完整详情）"
                                    } else {
                                        ""
                                    }
                                ))),
                        )
                        .child(
                            Button::new("toggle-coverage")
                                .small()
                                .ghost()
                                .label(if self.coverage_expanded {
                                    "收起"
                                } else {
                                    "查看详情"
                                })
                                .on_click(cx.listener(Self::on_toggle_coverage)),
                        ),
                );
            if self.coverage_expanded {
                for (index, coverage) in gaps.iter().enumerate() {
                    banner = banner.child(
                        div()
                            .id(format!("coverage-detail-{index}"))
                            .test_support()
                            .child(SelectableText::new(
                                format!("coverage-detail-{index}-text"),
                                SharedString::from(format!(
                                    "{} {}（已检查 {} 项）：{}",
                                    coverage.status.label(),
                                    coverage.source,
                                    coverage.checked,
                                    coverage.note
                                )),
                            )),
                    );
                }
            }
            content = content.child(banner);
        }
        content
    }

    fn render_filters(&self, cx: &mut Context<Self>, _p: Palette) -> Div {
        let mut categories = div().flex().items_center().gap_1();
        for category in CategoryFilter::ALL {
            let active = self.category == *category;
            categories = categories.child(Self::filter_chip(
                "category",
                category.key(),
                category.label(),
                active,
                cx,
                move |this, window, cx| {
                    this.select_category(*category, cx);
                    window.focus(&this.app_focus, cx);
                },
            ));
        }
        let mut sources = div().flex().items_center().gap_1();
        for source in SourceFilter::ALL {
            let active = self.source_filter == *source;
            sources = sources.child(Self::filter_chip(
                "source",
                source.key(),
                source.label(),
                active,
                cx,
                move |this, window, cx| {
                    this.select_source(*source, cx);
                    window.focus(&this.app_focus, cx);
                },
            ));
        }
        let mut scopes = div().flex().items_center().gap_1();
        for scope in ScopeFilter::ALL {
            let active = self.scope_filter == *scope;
            scopes = scopes.child(Self::filter_chip(
                "scope",
                scope.key(),
                scope.label(),
                active,
                cx,
                move |this, window, cx| {
                    this.select_scope(*scope, cx);
                    window.focus(&this.app_focus, cx);
                },
            ));
        }
        div()
            .w_full()
            .px_5()
            .py_2()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .w(px(390.))
                            .child(Input::new(&self.search).id("search").cleanable(true)),
                    )
                    .child(scopes),
            )
            .child(categories)
            .child(sources)
    }

    fn render_import_bar(&self, cx: &mut Context<Self>, p: Palette) -> Div {
        div()
            .mx_5()
            .mb_1()
            .px_3()
            .py_2()
            .rounded_lg()
            .bg(p.panel_alt)
            .border_1()
            .border_color(p.border)
            .flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .text_xs()
                    .text_color(p.muted)
                    .w(px(135.))
                    .child("打开已有 CLI/桌面报告"),
            )
            .child(
                div().flex_1().child(
                    Input::new(&self.import_path)
                        .id("import-path")
                        .cleanable(true),
                ),
            )
            .child(
                Button::new("choose-report")
                    .primary()
                    .small()
                    .label("选择报告文件…")
                    .on_click(cx.listener(Self::on_choose_report)),
            )
            .child(
                Button::new("load-report")
                    .small()
                    .label("读取路径")
                    .on_click(cx.listener(Self::on_open_report)),
            )
    }

    fn render_list(&self, cx: &mut Context<Self>, p: Palette, rows: Vec<EntryRow>) -> Div {
        let count = rows.len();
        let selected = self.selected.clone();
        let view = cx.entity().downgrade();
        let list = uniform_list("entry-rows", rows.len(), move |range, _window, _cx| {
            range
                .map(|index| {
                    let row = rows[index].clone();
                    let active = selected.as_deref() == Some(row.id.as_str());
                    let weak = view.clone();
                    let target = row.id.clone();
                    let row_bg = if active {
                        if p.panel_alt == rgb(0x172033) {
                            rgb(0x1e3a5f)
                        } else {
                            rgb(0xe0f2fe)
                        }
                    } else {
                        p.panel
                    };
                    let mut title_line = div().flex().items_center().gap_2();
                    if let Some(severity) = row.severity {
                        title_line = title_line.child(severity_badge(severity, p));
                    }
                    title_line = title_line
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .truncate()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(one_line(&row.name)),
                        )
                        .child(div().text_xs().text_color(p.muted).child(row.id.clone()));
                    let mut meta = format!(
                        "{} · {} · {}",
                        row.source,
                        row.scope,
                        shorten(&row.origin, 52)
                    );
                    if !row.flags.is_empty() {
                        meta.push_str("  ·  ");
                        meta.push_str(&row.flags);
                    }
                    let accessibility_label =
                        SharedString::from(format!("启动项 {} {}", row.id, row.name));
                    div()
                        .id(SharedString::from(format!("entry-row-{index}")))
                        .w_full()
                        .h(px(68.))
                        .px_4()
                        .py_2()
                        .flex()
                        .flex_col()
                        .justify_center()
                        .gap_1()
                        .bg(row_bg)
                        .border_b_1()
                        .border_color(p.border)
                        .cursor_pointer()
                        .role(Role::Button)
                        .aria_label(accessibility_label)
                        .child(title_line)
                        .child(
                            div()
                                .text_xs()
                                .text_color(p.muted)
                                .truncate()
                                .child(SharedString::from(meta)),
                        )
                        .on_click(move |_, window, cx| {
                            let id = target.clone();
                            let _ = weak.update(cx, |this, cx| {
                                this.select_entry(id, window, cx);
                            });
                        })
                        .test_support()
                        .into_any_element()
                })
                .collect()
        })
        .track_scroll(&self.list_scroll)
        .w_full()
        .h_full();
        let list_area = if count == 0 {
            div()
                .flex_1()
                .min_w(px(0.))
                .h_full()
                .flex()
                .items_center()
                .justify_center()
                .p_6()
                .child(div().text_color(p.muted).child(if self.report.is_some() {
                    "当前筛选条件下没有启动项。"
                } else if matches!(self.scan_state, ScanState::Scanning) {
                    "正在扫描本机启动配置…"
                } else {
                    LIST_EMPTY_SCAN_PROMPT
                }))
        } else {
            div()
                .flex_1()
                .min_w(px(0.))
                .h_full()
                .overflow_hidden()
                .child(list)
        };
        div()
            .w(px(430.))
            .flex_none()
            .h_full()
            .bg(p.panel)
            .flex()
            .flex_col()
            .child(
                div()
                    .px_4()
                    .py_2()
                    .flex()
                    .justify_between()
                    .border_b_1()
                    .border_color(p.border)
                    .child(div().font_weight(FontWeight::SEMIBOLD).child("启动项"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(p.muted)
                            .child(SharedString::from(format!(
                                "{} / {} 项",
                                count,
                                self.report
                                    .as_ref()
                                    .map(|report| report.entries.len())
                                    .unwrap_or(0)
                            ))),
                    ),
            )
            .child(list_area)
    }

    fn render_detail(
        &self,
        detail: Option<DetailView>,
        has_report: bool,
        p: Palette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mono = cx.theme().mono_font_family.clone();
        let mut panel = div()
            .id("detail-pane")
            .track_focus(&self.detail_focus)
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_detail_mouse_down))
            .flex_1()
            .min_w(px(0.))
            .h_full()
            .bg(p.bg)
            .flex()
            .flex_col();
        let Some(detail) = detail else {
            return panel.child(
                div()
                    .id("detail-scroll")
                    .test_support()
                    .flex_1()
                    .min_h(px(0.))
                    .overflow_y_scroll()
                    .p_5()
                    .child(div().mt_8().text_color(p.muted).child(SelectableText::new(
                        "detail-empty",
                        if has_report {
                            "选择左侧启动项查看原始配置、事实依据和排查建议。"
                        } else {
                            DETAIL_EMPTY_SCAN_PROMPT
                        },
                    ))),
            );
        };
        let mut header = div()
            .w_full()
            .px_5()
            .pt_4()
            .pb_3()
            .flex()
            .flex_col()
            .gap_2()
            .border_b_1()
            .border_color(p.border)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(p.muted)
                            .child(SelectableText::new(
                                format!("detail-{}-id", detail.id),
                                clean(&detail.id),
                            )),
                    )
                    .child(div().text_xs().text_color(p.muted).child("·"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(p.muted)
                            .child(SelectableText::new(
                                format!("detail-{}-source", detail.id),
                                SharedString::from(format!("{} · {}", detail.source, detail.scope)),
                            )),
                    ),
            )
            .child(
                div()
                    .id(format!("detail-{}-name", detail.id))
                    .test_support()
                    .text_xl()
                    .font_weight(FontWeight::BOLD)
                    .child(SelectableText::new(
                        format!("detail-{}-name-text", detail.id),
                        clean(&detail.name),
                    )),
            );
        if !detail.description.is_empty() {
            header = header.child(div().text_color(p.muted).child(SelectableText::new(
                format!("detail-{}-description", detail.id),
                clean(&detail.description),
            )));
        }
        panel = panel.child(header);
        let mut body = div()
            .id("detail-scroll")
            .test_support()
            .flex_1()
            .min_h(px(0.))
            .w_full()
            .overflow_y_scroll()
            .p_5()
            .flex()
            .flex_col()
            .gap_3();
        let command_is_long = detail.command.chars().count() > COMMAND_PREVIEW_CHARS;
        let command_preview = if command_is_long && !self.command_expanded {
            shorten(&detail.command, COMMAND_PREVIEW_CHARS)
        } else {
            detail.command.clone()
        };
        let command_action = command_is_long.then(|| {
            Button::new("toggle-command")
                .small()
                .ghost()
                .label(if self.command_expanded {
                    "收起命令"
                } else {
                    "展开完整命令"
                })
                .on_click(cx.listener(Self::on_toggle_command))
                .into_any_element()
        });
        body = body.child(
            div()
                .rounded_lg()
                .bg(p.panel)
                .border_1()
                .border_color(p.border)
                .p_4()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(SelectableText::new(
                            format!("detail-{}-raw-title", detail.id),
                            "原始配置",
                        )),
                )
                .child(kv(
                    "来源位置",
                    &detail.origin,
                    p,
                    &format!("copy-detail-{}-origin", detail.id),
                    true,
                    Some(&mono),
                ))
                .child(kv_with_action(
                    "启动命令",
                    if detail.command.is_empty() {
                        "（无直接命令行；见启动对象）"
                    } else {
                        &command_preview
                    },
                    p,
                    &format!("copy-detail-{}-command", detail.id),
                    (!detail.command.is_empty()).then_some(detail.command.as_str()),
                    Some(&mono),
                    command_action,
                )),
        );
        if !detail.metadata.is_empty() {
            let mut meta = div().mt_2().flex().flex_col().gap_1();
            for (key, value) in &detail.metadata {
                meta = meta.child(kv(
                    key,
                    value,
                    p,
                    &format!("copy-detail-{}-meta-{key}", detail.id),
                    true,
                    Some(&mono),
                ));
            }
            body = body.child(
                div()
                    .rounded_lg()
                    .bg(p.panel)
                    .border_1()
                    .border_color(p.border)
                    .p_4()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(SelectableText::new(
                                format!("detail-{}-meta-title", detail.id),
                                "来源附加字段",
                            )),
                    )
                    .child(meta),
            );
        }
        if !detail.findings.is_empty() {
            let findings_header = div()
                .mt_1()
                .flex()
                .items_center()
                .justify_between()
                .gap_2()
                .child(section_title(
                    &format!("规则线索与人工核对（{}）", detail.findings.len()),
                    &format!("detail-{}-findings-title", detail.id),
                    p,
                ))
                .child(
                    Button::new("toggle-findings")
                        .small()
                        .ghost()
                        .label(if self.findings_expanded {
                            "收起线索"
                        } else {
                            "展开线索"
                        })
                        .on_click(cx.listener(Self::on_toggle_findings)),
                );
            body = body.child(findings_header);
            if self.findings_expanded {
                for (finding_index, finding) in detail.findings.iter().enumerate() {
                    let finding_prefix = format!("detail-{}-finding-{finding_index}", detail.id);
                    let mut card = div()
                        .rounded_lg()
                        .bg(p.panel)
                        .border_1()
                        .border_color(p.border)
                        .p_4()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(selectable_severity_badge(
                                    finding.severity,
                                    format!("{finding_prefix}-severity"),
                                    p,
                                ))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(p.muted)
                                        .font_family(mono.clone())
                                        .child(SelectableText::new(
                                            format!("{finding_prefix}-id"),
                                            SharedString::from(format!(
                                                "{} · {}",
                                                finding.id, finding.rule_id
                                            )),
                                        )),
                                )
                                .child(div().font_weight(FontWeight::SEMIBOLD).child(
                                    SelectableText::new(
                                        format!("{finding_prefix}-title"),
                                        clean(&finding.title),
                                    ),
                                )),
                        )
                        .child(
                            div()
                                .id(format!("{finding_prefix}-summary"))
                                .test_support()
                                .child(SelectableText::new(
                                    format!("{finding_prefix}-summary-text"),
                                    clean(&finding.summary),
                                )),
                        )
                        .child(div().text_color(p.muted).child(SelectableText::new(
                            format!("{finding_prefix}-explanation"),
                            clean(&finding.explanation),
                        )));
                    if !finding.benign.is_empty() {
                        card = card.child(labelled_list(
                            "也可能是正常行为",
                            &finding.benign,
                            p,
                            &format!("{finding_prefix}-benign"),
                        ));
                    }
                    if !finding.next_steps.is_empty() {
                        card = card.child(labelled_list(
                            "建议的人工核对步骤",
                            &finding.next_steps,
                            p,
                            &format!("{finding_prefix}-next"),
                        ));
                    }
                    body = body.child(card);
                }
            }
        }
        let mut facts_header = div()
            .mt_1()
            .flex()
            .items_center()
            .justify_between()
            .gap_2()
            .child(section_title(
                &format!("事实与证据（{}）", detail.facts.len()),
                &format!("detail-{}-facts-title", detail.id),
                p,
            ));
        if !detail.facts.is_empty() {
            facts_header = facts_header.child(
                Button::new("toggle-facts")
                    .small()
                    .ghost()
                    .label(if self.facts_expanded {
                        "收起事实"
                    } else {
                        "展开事实"
                    })
                    .on_click(cx.listener(Self::on_toggle_facts)),
            );
        }
        body = body.child(facts_header);
        if detail.facts.is_empty() {
            body = body.child(div().text_color(p.muted).child(SelectableText::new(
                format!("detail-{}-facts-empty", detail.id),
                "这个条目没有附加事实。",
            )));
        } else if !self.facts_expanded {
            body = body.child(
                div()
                    .id("facts-collapsed")
                    .test_support()
                    .flex()
                    .items_center()
                    .gap_2()
                    .text_xs()
                    .text_color(p.muted)
                    .child(SelectableText::new(
                        format!("detail-{}-facts-collapsed", detail.id),
                        SharedString::from(format!(
                            "已收起 {} 条事实与证据；点击“展开事实”查看依据。",
                            detail.facts.len()
                        )),
                    )),
            );
        } else {
            for (fact_index, fact) in detail.facts.iter().enumerate() {
                let fact_prefix = format!("detail-{}-fact-{fact_index}", detail.id);
                let card = div()
                    .rounded_md()
                    .bg(p.panel)
                    .border_1()
                    .border_color(p.border)
                    .px_3()
                    .py_2()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(p.accent)
                                    .font_family(mono.clone())
                                    .child(SelectableText::new(
                                        format!("{fact_prefix}-id"),
                                        clean(&fact.id),
                                    )),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(p.muted)
                                    .font_family(mono.clone())
                                    .child(SelectableText::new(
                                        format!("{fact_prefix}-kind"),
                                        clean(&fact.kind),
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .id(format!("{fact_prefix}-summary"))
                            .test_support()
                            .child(SelectableText::new(
                                format!("{fact_prefix}-summary-text"),
                                clean(&fact.summary),
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(p.muted)
                            .font_family(mono.clone())
                            .child(SelectableText::new(
                                format!("{fact_prefix}-evidence"),
                                SharedString::from(format!("依据：{}", fact.evidence)),
                            )),
                    );
                if fact.kind == "pe.imports" {
                    // Import names are folded into the summary for other rules;
                    // keep the fact card compact instead of flooding the panel.
                }
                body = body.child(card);
            }
        }
        panel.child(body)
    }

    fn render_ai_panel(&self, cx: &mut Context<Self>, p: Palette) -> impl IntoElement {
        let thinking = matches!(self.ai_status, AiStatus::Thinking);
        let question = self.question_input.read(cx).value().to_string();
        let mut panel = div()
            .id("ai-scroll")
            .test_support()
            .w(px(390.))
            .flex_none()
            .h_full()
            .overflow_y_scroll()
            .bg(p.panel)
            .p_4()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::BOLD)
                            .child(SelectableText::new("ai-panel-title", "AI 助手（可选）")),
                    )
                    .child(
                        Button::new("close-ai")
                            .ghost()
                            .label("收起")
                            .on_click(cx.listener(Self::on_toggle_ai)),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(p.muted)
                    .child(SelectableText::new(
                        "ai-privacy-hint",
                        "本地证据不会自动联网。只有生成预览并点击发送后，才会把下方所选证据发送到填写的接口。AI 只能给建议，不能执行命令或修改规则结论。",
                    )),
            )
            .child(field_label("OpenAI 兼容端点", "ai-endpoint-label", p))
            .child(Input::new(&self.endpoint_input).id("ai-endpoint").cleanable(true))
            .child(field_label("模型", "ai-model-label", p))
            .child(Input::new(&self.model_input).id("ai-model").cleanable(true))
            .child(field_label(
                "API 密钥（仅当前会话内存；可留空给本机服务）",
                "ai-key-label",
                p,
            ))
            .child(Input::new(&self.key_input).id("ai-key"))
            .child(
                Button::new("toggle-privacy")
                    .ghost()
                    .label(match self.privacy {
                        Privacy::Standard => "隐私：标准（隐藏用户名和凭据）",
                        Privacy::Detailed => "隐私：详细（保留路径，仍移除凭据）",
                    })
                    .on_click(cx.listener(Self::on_toggle_privacy)),
            )
            .child(field_label("要问的问题", "ai-question-label", p))
            .child(Input::new(&self.question_input).id("ai-question").cleanable(true))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        Button::new("prepare-ai")
                            .primary()
                            .label("生成发送预览")
                            .on_click(cx.listener(Self::on_prepare_ai)),
                    )
                    .child(
                        Button::new("send-ai")
                            .label("发送给 AI")
                            .on_click(cx.listener(Self::on_send_ai)),
                    ),
            );
        let mut results = div()
            .flex()
            .flex_col()
            .gap_3()
            .track_focus(&self.ai_focus)
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_ai_mouse_down));
        if thinking {
            results = results.child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        Button::new("cancel-ai")
                            .ghost()
                            .label("取消等待")
                            .on_click(cx.listener(Self::on_cancel_ai)),
                    )
                    .child(
                        div()
                            .text_color(p.accent)
                            .child(SelectableText::new("ai-thinking", "等待 AI 响应…")),
                    ),
            );
        }
        if let Some(pack) = &self.ai_preview {
            let exact = hunter_ai::request_preview(pack, &question);
            results = results
                .child(
                    div()
                        .text_xs()
                        .text_color(p.muted)
                        .child(SelectableText::new(
                            "ai-preview-summary",
                            SharedString::from(format!(
                                "已生成发送预览：{} 启动项 / {} 事实；脱敏 {} 处；省略 {} 启动项 / {} 事实 / {} 线索",
                                pack.included_entry_ids.len(),
                                pack.included_fact_ids.len(),
                                pack.redactions,
                                pack.omitted_entries,
                                pack.omitted_facts,
                                pack.omitted_findings
                            )),
                        )),
                )
                .child(
                    div()
                        .id("ai-preview")
                        .test_support()
                        .h(px(230.))
                        .overflow_y_scroll()
                        .rounded_md()
                        .bg(p.panel_alt)
                        .border_1()
                        .border_color(p.border)
                        .p_3()
                        .text_xs()
                        .child(SelectableText::new("ai-preview-content", clean(&exact))),
                );
        } else {
            results = results.child(
                div()
                    .rounded_md()
                    .bg(p.panel_alt)
                    .border_1()
                    .border_color(p.border)
                    .p_3()
                    .text_xs()
                    .text_color(p.muted)
                    .child(SelectableText::new(
                        "ai-preview-empty",
                        "尚未生成上下文。默认只包含当前选中的启动项及相关事实；未选择时包含整个报告，并明确标注因长度预算省略的内容。",
                    )),
            );
        }
        match &self.ai_status {
            AiStatus::Idle => {}
            AiStatus::Thinking => {
                results = results
                    .child(div().rounded_md().bg(p.accent_soft).p_3().text_xs().child(
                    SelectableText::new(
                        "ai-requesting",
                        "正在请求模型。取消后旧请求结果会被丢弃；期间可以继续筛选或查看本地证据。",
                    ),
                ));
            }
            AiStatus::Done => {}
            AiStatus::Cancelled => {
                results = results.child(div().text_xs().text_color(p.muted).child(
                    SelectableText::new("ai-cancelled", "已取消等待。不会显示旧响应。"),
                ));
            }
            AiStatus::Error(error) => {
                results = results.child(
                    div()
                        .id("ai-error-box")
                        .test_support()
                        .rounded_md()
                        .bg(p.high_bg)
                        .text_color(p.high_fg)
                        .p_3()
                        .text_xs()
                        .child(SelectableText::new(
                            "ai-error",
                            SharedString::from(format!("请求失败：{error}")),
                        )),
                );
            }
        }
        if let Some(advice) = &self.ai_advice {
            let mut card = div()
                .rounded_lg()
                .bg(p.panel_alt)
                .border_1()
                .border_color(p.border)
                .p_3()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(SelectableText::new(
                            "ai-advice-title",
                            "模型建议（未经验证）",
                        )),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(p.muted)
                        .child(SelectableText::new(
                            "ai-advice-meta",
                            SharedString::from(format!(
                                "模型：{} · 核对到 {} 条已提供的事实引用 · 仅作建议，未改动本地证据",
                                advice.model,
                                advice.cited_fact_ids.len()
                            )),
                        )),
                )
                .child(div().child(SelectableText::new(
                    "ai-advice-content",
                    clean(&advice.content),
                )));
            if !advice.unknown_fact_ids.is_empty() {
                card = card.child(
                    div()
                        .rounded_md()
                        .bg(p.warn_bg)
                        .text_color(p.warn_fg)
                        .p_2()
                        .text_xs()
                        .child(SelectableText::new(
                            "ai-advice-unknown",
                            SharedString::from(format!(
                                "回答引用了未提供的编号：{}。这些引用无法核对，请不要当作已证实事实。",
                                advice.unknown_fact_ids.join("、")
                            )),
                        )),
                );
            }
            if advice.cited_fact_ids.is_empty() {
                card = card.child(
                    div()
                        .rounded_md()
                        .bg(p.warn_bg)
                        .text_color(p.warn_fg)
                        .p_2()
                        .text_xs()
                        .child(SelectableText::new(
                            "ai-advice-uncited",
                            "回答没有引用任何已提供的事实编号，请仅把它当作泛化建议。",
                        )),
                );
            }
            results = results.child(card);
        }
        panel = panel.child(results);
        panel
    }

    fn render_status_bar(&self, p: Palette) -> Div {
        div()
            .w_full()
            .px_5()
            .py_2()
            .bg(p.panel)
            .border_t_1()
            .border_color(p.border)
            .text_xs()
            .text_color(p.muted)
            .child(one_line(&self.message))
    }
}

fn kv(
    key: &str,
    value: &str,
    p: Palette,
    id_prefix: &str,
    copyable: bool,
    mono: Option<&SharedString>,
) -> Div {
    kv_with_action(
        key,
        value,
        p,
        id_prefix,
        copyable.then_some(value),
        mono,
        None,
    )
}

fn kv_with_action(
    key: &str,
    value: &str,
    p: Palette,
    id_prefix: &str,
    copy_value: Option<&str>,
    mono: Option<&SharedString>,
    action: Option<AnyElement>,
) -> Div {
    let mut value_box = div()
        .flex_1()
        .min_w(px(0.))
        .id(format!("{id_prefix}-value-box"))
        .test_support()
        .child(SelectableText::new(
            format!("{id_prefix}-value"),
            clean(value),
        ));
    if let Some(mono) = mono {
        value_box = value_box.font_family(mono.clone());
    }
    let mut row = div()
        .flex()
        .items_start()
        .gap_2()
        .child(
            div()
                .w(px(105.))
                .flex_none()
                .text_xs()
                .text_color(p.muted)
                .child(SelectableText::new(
                    format!("{id_prefix}-label"),
                    clean(key),
                )),
        )
        .child(value_box);
    if let Some(action) = action {
        row = row.child(action);
    }
    if let Some(copy_value) = copy_value {
        row = row.child(
            Clipboard::new(SharedString::from(id_prefix.to_string()))
                .value(sanitize_text(copy_value))
                .tooltip("复制")
                .accessibility_label(SharedString::from(format!("复制 {key}"))),
        );
    }
    row
}

fn section_title(text: &str, id: &str, _p: Palette) -> Div {
    div()
        .mt_1()
        .font_weight(FontWeight::BOLD)
        .child(SelectableText::new(
            SharedString::from(id.to_string()),
            SharedString::from(text.to_string()),
        ))
}

fn field_label(text: &str, id: &str, p: Palette) -> Div {
    div()
        .text_xs()
        .text_color(p.muted)
        .child(SelectableText::new(
            SharedString::from(id.to_string()),
            SharedString::from(text.to_string()),
        ))
}

fn labelled_list(title: &str, items: &[String], p: Palette, id_prefix: &str) -> Div {
    let mut list = div().flex().flex_col().gap_1();
    for (index, item) in items.iter().enumerate() {
        list = list.child(
            div()
                .flex()
                .gap_2()
                .child(div().text_color(p.muted).child("•"))
                .child(div().flex_1().child(SelectableText::new(
                    format!("{id_prefix}-item-{index}"),
                    clean(item),
                ))),
        );
    }
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(p.muted)
                .child(SelectableText::new(
                    format!("{id_prefix}-title"),
                    SharedString::from(title.to_string()),
                )),
        )
        .child(list)
}

fn open_directory(directory: &Path) -> Result<(), String> {
    if !directory.is_dir() {
        return Err(format!("导出文件夹已不存在：{}", directory.display()));
    }
    let program = if cfg!(windows) {
        "explorer.exe"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    Command::new(program)
        .arg(directory)
        .spawn()
        .map(|_| ())
        .map_err(|error| format!("无法打开导出文件夹 {}：{error}", directory.display()))
}

fn non_overwriting_export_directory(requested: &Path) -> PathBuf {
    let occupied = ["hunter-report.json", "hunter-report.md"]
        .iter()
        .any(|name| requested.join(name).exists());
    if !occupied {
        return requested.to_path_buf();
    }
    let mut index = 1u64;
    loop {
        let candidate = requested.join(format!("hunter-export-{index}"));
        if !candidate.exists() {
            return candidate;
        }
        index += 1;
    }
}

pub fn run(
    initial_report: Option<ScanReport>,
    initial_report_path: Option<PathBuf>,
    auto_scan: bool,
) {
    application()
        .with_assets(gpui_kit::assets::Assets)
        .run(move |cx| {
            gpui_kit::init(cx);
            let options = WindowOptions {
                titlebar: Some(TitlebarOptions {
                    title: Some("Hunter · 自启动排查".into()),
                    ..Default::default()
                }),
                window_bounds: Some(WindowBounds::Windowed(Bounds {
                    origin: point(px(80.), px(60.)),
                    size: size(px(1440.), px(920.)),
                })),
                window_min_size: Some(size(px(1040.), px(680.))),
                ..Default::default()
            };
            #[cfg(target_os = "linux")]
            let options = WindowOptions {
                icon: window_icon(),
                ..options
            };
            open_window(options, cx, move |window, cx| {
                let view = cx.new(|cx| HunterApp::new(window, cx, initial_report));
                if let Some(path) = initial_report_path {
                    view.update(cx, |this, cx| {
                        if this.report.is_some() {
                            this.last_report_path =
                                Some(std::path::absolute(&path).unwrap_or(path));
                            cx.notify();
                        }
                    });
                }
                if auto_scan {
                    view.update(cx, |this, cx| this.request_scan(cx));
                }
                view
            })
            .detach_and_log_err(cx);
        });
}

#[cfg(target_os = "linux")]
fn window_icon() -> Option<Arc<image::RgbaImage>> {
    let bytes = include_bytes!("../../../assets/hunter-256.png");
    let decoded = image::load_from_memory(bytes).ok()?.to_rgba8();
    Some(Arc::new(decoded))
}

/// Helper used by view tests and kept public for a future "select all" action.
pub fn ensure_visible_selection(
    selected: &mut Option<String>,
    rows: &[EntryRow],
) -> Option<String> {
    let ids: BTreeSet<&str> = rows.iter().map(|row| row.id.as_str()).collect();
    if selected.as_deref().is_some_and(|id| ids.contains(id)) {
        return selected.clone();
    }
    *selected = rows.first().map(|row| row.id.clone());
    selected.clone()
}
