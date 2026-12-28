# 第三方组件

Hunter 使用 Rust 生态组件。完整依赖版本与传递关系固定在仓库的 `Cargo.lock`；各组件的版权与许可证文本随其 crate 分发，发布时应保留对应许可证信息。

| 组件 | 用途 | 许可证 |
|---|---|---|
| GPUI Kit、GPUI Kit Assets、GPUI Base、GPUI Component | 桌面 UI、主题、图标、测试支持 | Apache-2.0 |
| GPUI / gpui-pre 平台与渲染组件 | 原生 GPU 窗口与文本/布局 | Apache-2.0 |
| `windows`、`windows-sys` | Windows API、离线签名验证 | MIT OR Apache-2.0 |
| `winreg` | 只读注册表 | MIT |
| `lnk` | `.lnk` 快捷方式解析 | MIT |
| `roxmltree` | 计划任务 XML 读取 | MIT OR Apache-2.0 |
| `serde`、`serde_json` | 报告序列化 | MIT OR Apache-2.0 |
| `clap` | 命令行参数 | MIT OR Apache-2.0 |
| `regex` | 脱敏与引用核对 | MIT OR Apache-2.0 |
| `reqwest`、`rustls`、`ring` 等 | 可选 AI 的 HTTPS 请求 | MIT/Apache-2.0 或各自兼容许可证 |
| `base64`、`thiserror`、`libc` | 编码、错误类型、Unix 权限 | MIT OR Apache-2.0 |

GPUI Kit 及其组件按 Apache-2.0 分发；GPUI 由 Zed Industries 开发，GPUI Kit 由 Longbridge 开发。图标来自 Lucide/Isocons 等上游，具体署名随 `gpui-kit-assets` 资源分发。Hunter 不修改这些组件的许可证，也不把第三方代码声明为自有代码。

发布包只包含 Hunter 的二进制、`LICENSE` 和本说明；如发布政策要求完整许可证文本，请从固定的 Cargo registry 源码或构建产物中收集各依赖的 LICENSE/NOTICE。上游 GPUI Kit 项目页：<https://gpui-kit.com>。
