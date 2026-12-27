#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!(
            "Hunter 桌面端\n用法：hunter [REPORT.json]\nWindows 桌面端扫描需要管理员权限。不带报告参数时只打开空工作区；点击「开始扫描」或「重新扫描」会先请求 UAC，确认后在新窗口以管理员身份自动只读扫描，取消则保留当前界面。也可在界面中打开报告或导出 JSON/Markdown。"
        );
        return;
    }
    let auto_scan = args
        .iter()
        .any(|arg| arg == hunter_desktop::ELEVATED_SCAN_ARG);
    let report_arg = args
        .iter()
        .find(|arg| !arg.starts_with("--"))
        .map(std::path::PathBuf::from);
    let initial = report_arg.as_ref().and_then(|path| {
        match fs::read_to_string(path)
            .map_err(|error| format!("无法读取 {}：{error}", path.display()))
            .and_then(|text| {
                serde_json::from_str::<hunter_core::ScanReport>(&text)
                    .map_err(|error| format!("不是有效的 Hunter 报告：{error}"))
            }) {
            Ok(report) => Some(report),
            Err(error) => {
                eprintln!("{error}");
                None
            }
        }
    });
    hunter_desktop::run(initial, report_arg, auto_scan);
}
