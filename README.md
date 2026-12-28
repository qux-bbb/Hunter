# Hunter

<img src="assets/hunter-256.png" width="128" height="128" alt="Hunter 图标">

Hunter 是一个只读、证据优先的自启动排查工具，面向 Windows 和 Linux。它把分散在注册表、启动文件夹、服务、计划任务和 Linux 启动配置中的条目整理成统一报告，并给出可核对的事实、线索与覆盖缺口。Hunter 不会执行、删除或修改启动配置。

Hunter 使用 Rust 实现，桌面端基于 GPUI Kit。目前项目处于**概念验证阶段**，功能范围、报告格式、规则和界面仍可能调整，不建议直接用于生产环境。

> Hunter 给出的是可核对的线索，不是恶意软件判决。

## 下载

前往 [GitHub Releases](https://github.com/qux-bbb/Hunter/releases) 下载最新版本，以及对应的 `.sha256` 校验文件：

- Windows x64：`Hunter-<版本>-windows-x64.zip`
- Linux x64：`Hunter-<版本>-linux-x64.tar.gz`

其中 `<版本>` 为实际发布版本，例如 `0.1.0`。每个压缩包包含图形界面程序、命令行程序、`LICENSE` 和 `THIRD_PARTY_NOTICES.md`。解压后即可运行，不需要安装。

使用说明、检查范围、隐私边界与构建方式见 [文档目录](docs/README.md)。
