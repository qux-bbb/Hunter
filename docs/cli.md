# 命令行使用

命令行程序名为 `hunter-cli`，与桌面端共享同一套扫描核心和报告格式。

## 快速开始

Windows：

```powershell
.\hunter-cli.exe scan
.\hunter-cli.exe scan --format json --output hunter-report.json
```

Linux：

```bash
./hunter-cli scan
./hunter-cli scan --format json --output hunter-report.json
```

生成的 JSON 报告可以直接传给桌面端打开。

## 命令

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

## 权限

CLI 不会自动请求 UAC，也不会强制提权；不以管理员身份运行仍可扫描，但可能无法读取受保护的任务定义。需要更高任务覆盖率时，请从「以管理员身份运行」的终端执行 `hunter-cli scan`。

## 隐藏目标排除

`--exclude-hidden PATH` 可重复指定文件或目录；命中该范围的隐藏目标文件仍会写入 `path.hidden_excluded` 信息事实，但不再产生 `HUNTER-HIDDEN-001`。内置排除范围限于 Microsoft Store 的 `WindowsApps`、Windows 组件存储 `WinSxS`、驱动存储 `DriverStore\FileRepository`，以及 `.profile`、`.bash_profile`、`.xinitrc` 等登录环境点文件；不会整目录排除 `Windows\System32`、`AppData` 或临时目录。

## DLL 检查

DLL 检查默认合并内置关注名单（当前 15 项，来源见[内置白加黑 DLL 关注名单](dll-watchlist.md)），`--watch-dll NAME` 只做追加。`hunter-cli watchlist` 可列出名称、类别、用法摘要和来源。

内置名与 `--watch-dll` 自定义名命中都产生 `HUNTER-DLL-002`。候选 DLL 与当前启动目标均签名有效，且签署者身份一致时不列出该候选（同一叶子证书 SHA-256，或规范化后相同的签署者显示名；忽略大小写、连续空白和末尾句点）。此外，签名有效且签署者为 Microsoft 的 VC++/UCRT 运行库（`vcruntime*`、`msvcp*`、`msvcr*`、`api-ms-win-crt-*.dll`、`ucrtbase.dll` 等）作为正常依赖不列出，即使与启动 EXE 的签名者不同。

其余内置名命中且签名有效但签名者不同则为低优先级候选；未签名或签名无效时根据启动 EXE 签名评为中或高。Windows 目录树（含 `System32` 等子目录）默认不做内置名单告警，只有用户显式把该名称加到 `--watch-dll` 才检查。

## 退出码

| 退出码 | 含义 |
|---|---|
| `0` | 扫描或命令完成，没有触发请求的阈值。 |
| `1` | 有线索达到 `--fail-on` 指定的优先级。 |
| `2` | 命令行用法错误（由 Clap 返回）。 |
| `3` | 指定了 `--require-complete`，但重要来源存在覆盖缺口。 |
| `4` | 报告读写或序列化失败。 |
| `5` | 发送预览后用户未确认。 |
| `6` | AI 请求失败；本地报告不受影响。 |

覆盖缺口优先于命中阈值返回：先返回 `3`，再判断 `1`。默认情况下，即使有线索也返回 `0`，方便交互使用；自动化场景请显式使用阈值或完整性要求。

AI 相关配置、发送范围和隐私边界见[隐私与 AI](privacy.md)。
