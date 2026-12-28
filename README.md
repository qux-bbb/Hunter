# Hunter

<img src="assets/hunter-256.png" width="128" height="128" alt="Hunter 图标">

Hunter 是一个只读、证据优先的自启动排查工具，面向 Windows 和 Linux。它把分散在注册表、启动文件夹、服务、计划任务和 Linux 启动配置中的条目整理成统一报告，再检查隐藏属性、拒绝访问、临时目录、同目录 DLL 和异常计划任务。

桌面端使用 **GPUI Kit 1.0.0**（上游 GPUI 后端），终端端与桌面端共享同一套 Rust 核心。发布物是压缩包，不需要安装，也不会把 Hunter 自己加入启动项。

图标为 Hunter 原创：深色圆角方块中的冰白 `H`、青色扫描桥与琥珀色聚焦透镜。Windows 可执行文件嵌入多尺寸 `.ico`；Linux 窗口读取 256px PNG；界面标题使用 64px PNG。图标源与生成脚本位于 `assets/` 和 `scripts/generate-icon.py`。

> Hunter 给出的是可核对的线索，不是恶意软件判决。覆盖不到的位置会明确显示为缺口。

## 快速开始

### Windows 便携包

解压后可直接运行，不需要预先以管理员身份启动；但**桌面端扫描本机需要管理员权限**，点击扫描按钮时会通过 UAC 请求提升：

```powershell
.\hunter-cli.exe scan
.\hunter-cli.exe scan --format json --output hunter-report.json
.\hunter.exe
.\hunter.exe hunter-report.json
```

桌面端启动时**不会自动扫描**，也不会在启动时弹出 UAC。不传报告参数时只打开空工作区，点击「开始扫描」并确认管理员权限后才会读取本机启动配置；传入 `REPORT.json` 时只展示该报告快照，点击「重新扫描」并确认管理员权限后才会读取当前系统。

在 Windows 上复用原「开始扫描」/「重新扫描」按钮：**扫描需要管理员权限**。若当前 Hunter 不是管理员，点击后先弹出系统 UAC 请求；确认后启动新的管理员 Hunter 实例并自动执行只读扫描（原窗口关闭），以便读取更多受保护的任务定义；如果取消 UAC 或提权失败，保留当前界面并显示提示，不执行扫描。已经以管理员身份运行时直接在当前窗口扫描。应用本身仍为 `asInvoker`，不会绕过 UAC。

CLI 不会自动请求 UAC，也不会强制提权；不以管理员身份运行仍可扫描，但可能无法读取受保护的任务定义。需要更高任务覆盖率时，请从“以管理员身份运行”的终端执行 `hunter-cli.exe scan`。

### Linux 便携包

```bash
./hunter-cli scan
./hunter-cli scan --format json --output hunter-report.json
./hunter
./hunter hunter-report.json
```

Linux 桌面端需要可用的 X11/Wayland、图形驱动与常见桌面运行库；终端扫描不依赖显示环境。详见 [发布与平台说明](docs/releasing.md)。

## 能检查什么

| 需求 | Hunter 的事实依据 |
|---|---|
| 隐藏文件 | 只看启动目标文件自身：Windows 文件带隐藏/系统属性，或 Linux 目标名带点前缀，命中时按**高优先级线索**处理。目录隐藏不参与，`AppData`、`ProgramData` 以及 `~/.config`、`~/.local` 等祖先不算。受保护系统包/组件路径、登录环境点文件和 `--exclude-hidden` 路径会排除，只保留为非线索事实。 |
| 文件夹拒绝访问 | 对发现的启动目标和所在目录做只读探测；区分不存在、拒绝访问和其他错误。读不到的位置同时进入覆盖清单。 |
| Temp 自启动 | 展开环境变量并跟随符号链接/目录联接点后，目标落在系统或用户临时目录。 |
| 白加黑 / 同目录 DLL | 读取 PE 导入表和延迟导入表；若同目录存在同名 DLL，报告遮蔽候选和签名状态。自动携带 [15 项内置银狐/游蛇白加黑关注名单](docs/dll-watchlist.md)，同目录出现名单内同名 PE 即告警（不要求出现在导入表），可用 `--watch-dll` 继续追加。与启动目标同签名者的有效 DLL、有效 Microsoft 签名的 VC++/UCRT 运行库按正常依赖省略；仅名称命中不代表恶意或已加载。 |
| 奇怪的计划任务 | 展示隐藏、高权限、重复触发器、脚本宿主、编码命令和目标路径。只对事实组合给出线索；Microsoft 内置任务基线会核验真实任务来源、动作组件位置和有效 Microsoft 签名（含系统目录 Catalog 签名），并解析 COM Handler 的组件；未通过核验的任务仍保留为候选。 |
| Windows 根目录中的非系统可执行程序 | 只列出实际存在、角色为可执行程序且**直接位于 Windows 根目录**（`%SystemRoot%` 这一层，如 `C:\Windows\app.exe`）的非 Microsoft 系统签名目标。不包含 `System32`、`SysWOW64`、`WinSxS`、`Windows\Temp` 等子目录，也不把脚本、DLL/模块、命令、目录或缺失目标算进去。签名有效且签署者为 `Microsoft Corporation`、`Microsoft Windows`、`Microsoft Windows Publisher` 或 `Microsoft Windows Software Compatibility Publisher` 的系统基线（如 `C:\Windows\explorer.exe`）不列出；非 Microsoft 签名、未签名/无效/未知文件仍列出。桌面端和 CLI 均有筛选。 |

Windows 采集：HKLM/HKCU 的 Run、RunOnce、策略 Run 及 32/64 位视图；同一位置、值名和展开命令仅在视图间重复时合并为一条，并把 `metadata.registry.view` 记为 `64,32`。另外采集启动文件夹（解析 `.lnk` 目标）、Winlogon Shell/Userinit/Taskman、自动启动的 Win32 服务及 `ServiceDll`，以及任务计划程序任务。任务名统一为带前导反斜杠的路径，并记录真实来源（`task.source`、`task.source_relative`）；`rundll32`/`regsvr32` 的相对模块参数按宿主目录解析；COM Handler 的 `ClassId` 会只读解析注册表中的 `InprocServer32`/`LocalServer32` 组件并加入动作目标。任务 XML 按字节读取，识别 UTF-8（含 BOM）、UTF-16LE/UTF-16BE（含 BOM 或无 BOM）以及 XML 声明中的常见编码（如 Windows-1252、GBK）；只有确实无法解码或 XML 损坏的文件才保留 `scheduled-tasks` 覆盖缺口。普通用户无法列举 `System32\Tasks` 时，会回退到 `schtasks.exe /Query /XML` 枚举当前权限可见的任务，并保留“仍可能不完整”的说明；桌面端可通过原扫描按钮的 UAC 提权重试以读取更多任务。

Linux 采集：系统与当前用户的 systemd 服务、定时器、socket/path 激活单元（读取 wants/requires 链接和 drop-in），XDG 自启动项，系统/用户 crontab 与 cron.d，rc.local，SysV `S*.d` 启动链接。仅采用只读文件访问，不执行发现的命令。

## 终端

```text
hunter-cli scan [--format table|json|markdown] [--output FILE]
                [--watch-dll custom.dll]... [--filter CATEGORY]
                [--exclude-hidden PATH]...
                [--fail-on info|low|medium|high] [--require-complete]
hunter-cli rules [--format text|json]
hunter-cli watchlist [--format text|json]
hunter-cli ask --report REPORT.json --question "..." \
               --endpoint https://api.example.test/v1 --model MODEL [--preview] [--detailed]
```

`--filter` 可取 `hidden`、`temp`、`access_denied`、`dll_shadow`、`dll_watch`、`scheduled_task`、`windows_dir` 等。`windows_dir` 返回清单而不是风险线索。

`--exclude-hidden PATH` 可重复指定文件或目录；命中该范围的隐藏目标文件仍会写入 `path.hidden_excluded` 信息事实，但不再产生 `HUNTER-HIDDEN-001`。内置排除范围限于 Microsoft Store 的 `WindowsApps`、Windows 组件存储 `WinSxS`、驱动存储 `DriverStore\FileRepository`，以及 `.profile`、`.bash_profile`、`.xinitrc` 等登录环境点文件；不会整目录排除 `Windows\System32`、`AppData` 或临时目录。

DLL 检查默认合并内置关注名单（当前 15 项，来源见 [docs/dll-watchlist.md](docs/dll-watchlist.md)），`--watch-dll NAME` 只做追加。`hunter-cli watchlist` 可列出名称、类别、用法摘要和来源。内置名与 `--watch-dll` 自定义名命中都产生 `HUNTER-DLL-002`；**候选 DLL 与当前启动目标均签名有效，且签署者身份一致时，不列出该候选**（同一叶子证书 SHA-256，或规范化后相同的签署者显示名；忽略大小写、连续空白和末尾句点）。此外，签名有效且签署者为 Microsoft 的 VC++/UCRT 运行库（`vcruntime*`、`msvcp*`、`msvcr*`、`api-ms-win-crt-*.dll`、`ucrtbase.dll` 等）作为正常依赖不列出，即使与启动 EXE 的签名者不同。其余内置名命中且签名有效但签名者不同则为低优先级候选，未签名或签名无效时根据启动 EXE 签名评为中或高。Windows 目录树（含 System32 等子目录）默认不做内置名单告警，只有用户显式把该名称加到 `--watch-dll` 才检查。

退出码：

| 退出码 | 含义 |
|---|---|
| `0` | 扫描/命令完成，没有触发请求的阈值。 |
| `1` | 有线索达到 `--fail-on` 指定的优先级。 |
| `2` | 命令行用法错误（由 Clap 返回）。 |
| `3` | 指定了 `--require-complete`，但重要来源存在覆盖缺口。 |
| `4` | 报告读写或序列化失败。 |
| `5` | 发送预览后用户未确认。 |
| `6` | AI 请求失败；本地报告不受影响。 |

覆盖缺口优先于命中阈值返回：先返回 `3`，再判断 `1`。默认情况下，即使有线索也返回 `0`，方便交互使用；自动化场景请显式使用阈值或完整性要求。

## 桌面端

- 顶部显示启动项数量、高/中/低优先级线索数、覆盖缺口，以及仅 Windows 报告出现的 Windows 根目录非系统程序数；启动项、高/中/低和 Windows 根目录统计卡可点击筛选，类别筛选也提供中/低优先级。覆盖缺口始终显示摘要横幅，可展开查看全部来源和完整说明。
- 左侧虚拟化列表只渲染可见区域，支持类别、来源、范围以及搜索筛选；切换筛选后选中项始终落在可见结果中。
- 右侧详情同时显示原始配置、附加字段、规则解释、正常解释、下一步和逐条事实依据；来源位置、启动命令和附加字段等路径/键值使用等宽字体，超过显示长度的启动命令可展开或收起，复制始终使用完整值。详情标题和来源在滚动时保持固定，规则线索与人工核对步骤可折叠，事实证据默认收起并按需展开。详情中的文字支持鼠标拖选，并按 Ctrl+C 复制所选内容。
- “打开报告”会弹出系统文件选择对话框读取 CLI 或桌面端导出的 JSON；取消或对话框不可用时，展开的栏中仍可手动输入路径并点击“读取路径”。打开成功（包括通过命令行参数直接打开报告）后显示“当前报告”栏，包含报告路径和“打开所在文件夹”按钮。
- “导出”会先弹出系统文件夹选择器，再把当前报告写入所选目录。如果目标目录已有同名报告，不会覆盖，而是在其中新建 `hunter-export-1`、`hunter-export-2` 等子目录保存新导出。导出成功后界面显示“最近导出”栏，包含实际文件夹路径和“打开文件夹”按钮，可直接在系统文件管理器中定位；可以点击“关闭”收起该栏。
- 扫描和 AI 请求在后台任务中执行。取消或发起新操作会使旧代次的结果失效，旧结果不会覆盖新界面。
- 常用快捷键：`Ctrl+F` 聚焦搜索，`Ctrl+O` 打开报告，`Ctrl+E` 导出，`F5` 或 `Ctrl+R` 重新扫描，`Esc` 依次关闭 AI 面板、关闭导入栏或清除搜索，上下方向键在列表焦点下切换启动项；文本输入框聚焦时方向键仍用于编辑。
- 扫描期间原「开始扫描」/「重新扫描」按钮显示旋转指示器和“扫描中…”，处于不可点击状态；头部下方同时显示醒目的扫描进度横幅，取消扫描仍可用。
- Windows 下点击「开始扫描」或「重新扫描」时，非管理员会先请求 UAC 并启动新的管理员实例自动扫描；取消或失败会保留当前窗口与已有结果。没有单独的提权按钮，也不会静默提权。
- 主题跟随 GPUI Kit 的明暗设置；主要操作和列表行具有可访问名称。

## 可选 AI 助手

基础扫描完全离线。AI 默认不调用，只有填写端点/模型/问题、点击“生成发送预览”并确认发送后才会联网。

- 兼容 OpenAI 式 `/chat/completions` 接口，可连接云端或本机模型；远程端点必须 HTTPS，仅 `localhost`、`127.0.0.1`、`[::1]` 可用 HTTP。
- 端点使用标准 URL 解析，忽略首尾空白和粘贴时可能夹带的零宽/格式字符；修改端点、模型、密钥或问题会清除上一次请求错误或旧回答，并取消进行中的请求。
- 密钥只来自环境变量或当前窗口的密码输入框，不写入报告、日志或配置文件。命令行可用 `HUNTER_AI_ENDPOINT`、`HUNTER_AI_MODEL`、`HUNTER_AI_API_KEY`。
- 默认只发送所选启动项及相关事实；未选择时发送完整报告的紧凑上下文，达到长度预算时明确列出省略数量。
- 默认隐藏路径中的用户名，移除密码、令牌、Cookie、URL 凭据等；切换为“详细”仍会移除已识别的凭据。
- 请求不包含工具定义。模型返回内容单独标为“未经验证的建议”，不能写入证据、改变规则结论或执行命令；回答中的 `F0001` 引用会与已提供的证据编号核对，未知编号会显示警告。
- AI 面板的说明、发送预览、等待/错误状态和模型回答同样支持鼠标拖选并用 Ctrl+C 复制。
- AI 面板从右侧覆盖在详情之上，不再挤压启动项列表或详情宽度；可按 `Esc` 或面板内的收起按钮关闭。

限制和脱敏边界见 [隐私与 AI 说明](docs/privacy.md)。

## 构建与测试

需要 Rust stable（本仓库在 Rust 1.100.1 上验证）和 Windows 的 MSVC 构建工具，或 Linux 的系统图形/字体开发库。依赖版本由 `Cargo.lock` 固定，GPUI Kit 固定为 `=1.0.0`，不启用实验性的 GPUI Fast 后端。

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p hunter-cli -p hunter-desktop
```

UI 交互测试位于 `crates/hunter-desktop/tests/ui.rs`，使用 GPUI Kit 的 `test-support` 在无头窗口中渲染真实组件、点击筛选、输入搜索并打开 AI 预览。

打包：

```powershell
.\scripts\package-windows.ps1
```

```bash
bash scripts/package-linux.sh
```

产物在 `dist/`。脚本只构建压缩包和校验和，不会打标签或创建 GitHub Release。

## 文档

- [架构](docs/architecture.md)
- [规则与事实](docs/rules.md)
- [隐私与 AI](docs/privacy.md)
- [发布与平台说明](docs/releasing.md)
- [第三方组件](THIRD_PARTY_NOTICES.md)

## 首版不包含

完整磁盘查毒、内核驱动、WMI 事件订阅、进程内存、启动项删除/隔离、Linux 共享库劫持、跨时间基线比较，以及 macOS/ARM64 发布包。
