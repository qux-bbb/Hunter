# 发布与平台说明

## 版本约定

当前初始版本是 `0.1.0`，项目处于概念验证阶段，功能范围、报告格式和接口仍可能调整。版本号、Git 标签和 GitHub Release 的改动必须先得到用户明确同意。打包脚本只读取 `Cargo.toml` 中的版本并生成压缩包/校验和，不修改版本、不创建标签、不推送、不创建 Release。

## 本地构建与测试

需要 Rust stable，以及 Windows 的 MSVC 构建工具或 Linux 的系统图形/字体开发库。依赖版本由 `Cargo.lock` 固定，GPUI Kit 固定为 `=1.0.0`，不启用实验性的 GPUI Fast 后端。

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p hunter-cli -p hunter-desktop
```

UI 交互测试位于 `crates/hunter-desktop/tests/ui.rs`，使用 GPUI Kit 的 `test-support` 在无头窗口中渲染真实组件、点击筛选、输入搜索并打开 AI 预览。打包使用下文对应平台的脚本，产物位于 `dist/`；脚本只构建压缩包和校验和，不会打标签或创建 GitHub Release。

## Windows 构建与便携包

要求：Rust stable、MSVC 构建工具、系统 WebView 无关（桌面端不依赖 WebView）。

```powershell
.\scripts\package-windows.ps1
```

生成的 `dist\Hunter-0.1.0-windows-x64.zip` 包含：

- `hunter-cli.exe`：命令行程序；
- `hunter.exe`：GPUI Kit 图形界面程序；
- `LICENSE`：Hunter 的许可证文本；
- `THIRD_PARTY_NOTICES.md`：第三方组件与许可证说明。

解压目录可直接运行；脚本不写注册表、不创建服务、不创建快捷方式。GPUI 使用图形驱动，不需要安装应用运行时。运行时不需要 README、文档或图标源文件，因此这些文件不进入发布包。

Windows 资源脚本 `crates/hunter-desktop/hunter.ico.rc` 把 `assets/hunter.ico` 嵌入 `hunter.exe`。图标设计为深色圆角方块中的冰白 `H`、青色扫描桥与琥珀色聚焦透镜；由 `scripts/generate-icon.py` 使用 Pillow/numpy 本地生成，重建后应同步提交 `assets/`。Linux 窗口从 256px PNG 设置图标；Windows/Linux 可执行文件均已包含运行所需图标，README、文档、图标源文件和 `Cargo.lock` 只保留在源码仓库。

## Linux 构建与便携包

在 x86_64 Linux 原生构建机上安装图形与字体开发依赖。Ubuntu 示例：

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config libxkbcommon-dev \
  libxkbcommon-x11-dev libwayland-dev libx11-xcb-dev libxcb1-dev \
  libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxcb-xkb-dev \
  libxrandr-dev libxi-dev libfontconfig1-dev libvulkan-dev
cargo build --release -p hunter-cli -p hunter-desktop
bash scripts/package-linux.sh -NoBuild   # 若脚本不带 -NoBuild，会先自动构建
```

脚本生成本地 `dist/Hunter-0.1.0-linux-x64.tar.gz` 和 SHA-256 校验和。需要 `x86_64` 架构和常见的 X11/Wayland、Vulkan/OpenGL、字体与桌面运行库；不同发行版的包名不同，这里不包含系统库。解压后可直接运行两个程序，不需要 root 安装，也不需要 systemd 服务。

Linux 压缩包同样只包含 `hunter-cli`、`hunter`、`LICENSE` 和 `THIRD_PARTY_NOTICES.md`。

## 自动化矩阵

`.github/workflows/ci.yml` 在 `windows-latest` 和 `ubuntu-latest` 上分别：

1. 检查格式、Clippy 和核心/CLI/AI 测试；
2. 用 GPUI Kit `test-support` 运行无头桌面交互测试；
3. 构建 release 二进制并调用对应平台的打包脚本；
4. 上传 `dist/` 产物作为 workflow artifact（不会创建 GitHub Release）。

Windows 与 Linux 的构建、测试和打包由 GitHub Actions 在两个原生 runner 上执行；本地构建需要对应的工具链与图形/字体开发依赖。

## 权限与覆盖

- 普通权限即可运行。Windows 任务目录可能拒绝访问；Hunter 会尝试通过任务计划程序读取当前权限可见的任务，并把“可能仍有不可见任务”保留为部分覆盖。
- Windows 服务读取的是注册表启动配置，不包括内核驱动和按需启动服务；`Winlogon` 不包含 Notify 包；WMI 持久化不在当前范围。
- Linux systemd 采集依据文件系统链接和 drop-in，不调用每个用户的 systemd 管理器，也不模拟发行版全部 preset；普通用户可能无法读取其他用户的 crontab。
- 受限读取通过 `coverage` 降级，不会静默当作已检查。

## GPUI Kit 依赖策略

- 固定 `gpui-kit = "=1.0.0"`，`Cargo.lock` 随仓库保存。
- 只通过 `gpui-kit` 门面使用 GPUI/基础层/组件；不额外依赖另一套上游 GPUI。
- 默认使用固定上游 GPUI 后端，不启用实验性 `gpui-fast`、WebView 或 JavaScript 扩展运行时。
- 升级 GPUI Kit 或任何会改变依赖图的改动，需要重新运行无头 UI 测试和两平台构建。

## 已知限制

- 不提供启动项删除、隔离或自动修复，也不以管理员身份执行任何启动项；UAC 提权只用于桌面端的只读扫描。
- DLL 规则只分析静态导入表和一层同目录文件，不能证明 DLL 在运行时实际加载。
- Windows 目录可写性当前为未知，未生成 `path.parent_writable`。
- systemd 配置解析覆盖常见服务/定时器/激活单元与 drop-in，但不是完整 systemd 语义模拟器。
- 旧 Linux 发行版使用非 systemd init、runit、OpenRC 时只检查 XDG/cron/rc.local/SysV 可见项，其他来源属于覆盖之外。
- 目前不生成 ARM64、macOS 或其他 Linux 架构的产物。
- 不包含完整磁盘查毒、内核驱动、WMI 事件订阅、进程内存、Linux 共享库劫持或跨时间基线比较。
