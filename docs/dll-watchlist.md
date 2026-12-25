# 内置白加黑 DLL 关注名单

调研日期：2026-12-23。名单依据公开的银狐/游蛇（Silver Fox / SwimSnake）及相关应急响应报告整理，关注的是**启动程序同目录中出现同名 DLL** 这一白加黑特征，不是恶意软件确诊名单。

来源中的恶意 DLL 文件名会随活动变化，部分名称也是常见开源/第三方库或系统库。合法软件、安装器或更新器完全可能携带同名且有效签名的 DLL，因此命中名单只生成需要人工核对的线索。

## 当前内置名称（15 项）

| DLL 文件名（大小写不敏感） | 类别 | 报告中的相关用法 | 来源 |
|---|---|---|---|
| `version.dll` | 系统库劫持 | 伪装版本查询库、转发导出并继续投递 | [360 安全 2025-12][360] |
| `userenv.dll` | 系统库劫持 | 与 `version.dll` 并列提及的常见白加黑劫持目标 | [360 安全 2025-12][360] |
| `cryptbase.dll` | 系统库劫持 | 投放到微信安装目录，同目录伪造加密 API 库 | [360 安全 2025-11/12][360] |
| `d3dcompiler_74.dll` | 系统库劫持 | 同一微信劫持活动中的另一伪造系统库名 | [360 安全 2025-11/12][360] |
| `libcurl.dll` | 组件侧载 | `OTGContainer.exe` 同目录的恶意 `libcurl.dll`，在入口点读取加密数据并转入后续加载 | [银狐应急复盘 2026-07][curl] |
| `libcef.dll` | 组件侧载 | 合法签名的 `CEFProcess.exe` 加载同目录未签名 `libcef.dll` | [亚信安全 2025-11][libcef]；[微步在线 2025-12][tb] |
| `UxEnhance64.dll` | 组件侧载 | MSI 样本释放到 `C:\Users\Public` 随机目录的侧加载 DLL | [奇安信天穹沙箱 2026-08][qax] |
| `XPSPLOG.dll` | 组件侧载 | 随机命名宿主 EXE 侧加载 `XPSPLOG.dll` 执行解密逻辑 | [火绒安全 2026-07][hr] |
| `npwzwmc64.dll` | 组件侧载 | 样本 overlay 释放的侧加载 DLL 组件 | [火绒安全 2026-07][hr] |
| `wjcapture.dll` | 组件侧载 | 篡改的模拟器安装包释放的白加黑组件，读取 `Update.xml` | [瑞星 2026-07][rs] |
| `Pal7Base.dll` | 组件侧载 | 带腾讯签名的 `Pal7.exe` 同目录恶意 DLL，使用指令膨胀 | [奇安信攻防社区 2026-10][qax_bbs] |
| `assimp-vc142-mt.dll` | 组件侧载 | 同批第二组白加黑恶意 DLL，使用指令膨胀 | [奇安信攻防社区 2026-10][qax_bbs] |
| `DBGBufferp.dll` | 组件侧载 | 仿冒 FinalShell 活动中的白加黑 DLL | [安天 CERT 2025-09][antiy09] |
| `stardict-editor.dll` | 组件侧载 | 仿冒 WPS 安装包活动中的白加黑 DLL，对 `_8` 文件解密 | [安天 CERT 2025-11][antiy11] |
| `dll1.dll` | 样本命名模块 | 与 `stardict-editor.dll` 同批的加载 DLL | [安天 CERT 2025-11][antiy11] |

## 为什么不是“有这些名字就一定是恶意”

- `libcef.dll`、`libcurl.dll`、`assimp-vc142-mt.dll`、`version.dll` 等名称被合法应用和开源组件广泛使用；`stardict-editor.dll` 等也可能对应正常软件组件。
- 规则只确认同一层目录中存在同名、大小不超过 128 MiB、可静态解析的 PE 文件；不判断该 DLL 是否真的被加载，也不做哈希信誉或厂商来源归属。
- 反过来，攻击者可以随机化 DLL 名称，名单不能覆盖所有白加黑样本；未签名的未知名称仍可能由 `HUNTER-DLL-001`（导入表与同目录同名文件匹配）发现，也可以继续用 `--watch-dll NAME` 追加关注名。
- 仅在其他活动中出现于内存注入、下载阶段，或未确认是“同目录侧加载”的模块名，没有并入这份名单。

## 告警条件与优先级

- **检测位置**：启动目标为实际存在的 PE 文件，且角色为 `executable` 或 `module`；枚举其父目录的直接文件，不递归子目录。启动目标位于 Windows 目录树（含 `System32` 等子目录）时，内置名单不产生线索，避免把系统目录正常 DLL 当异常；用户显式 `--watch-dll` 同一个名称时才绕过这个抑制。这里是 DLL 噪声抑制，与 `windows_dir` 清单只列 Windows 根目录中非 Microsoft 系统签名的可执行程序的范围不同。
- **不要求导入**：内置名称出现在同目录即可命中 `HUNTER-DLL-002`。如果同名 DLL 又被启动 EXE 的普通/延迟导入表引用，仍只生成 `HUNTER-DLL-002`，不再重复生成通用 `HUNTER-DLL-001`。
- **同签名省略**：候选 DLL 与当前启动目标都签名有效时，若叶子签名证书 SHA-256 相同，或签署者显示名规范化后相同（忽略大小写、连续空白和末尾句点），认为签名一致，直接不列出：不生成 `dll.sibling` 事实、不产生规则、不出现在同目录 DLL 筛选，也不出现在详情里。这样会同时隐藏合法软件随附的同厂商依赖和同厂商 DLL 使用续期证书的情况。签名者不同、任一方未签名/签名无效/签名未知，或缺少签名者身份时仍保留为候选。`pe.signature` 与 `dll.sibling` 的 `data` 保留 `signer` 和 `signer_cert_sha256` 便于审计。
- **Microsoft VC++ 运行库基线**：候选 DLL 的签名有效、签署者为 Microsoft 发布者（包括 `Microsoft Corporation` 和 `Microsoft Windows Software Compatibility Publisher`），且文件名属于 VC/UCRT 运行库时，也直接跳过。覆盖 `api-ms-win-crt-*.dll`、`ucrtbase.dll`、`msvcp_win.dll`、带版本号的 `vcruntime*`、`msvcp*`、`msvcr*`、`concrt*`、`vcomp*`、`vccorlib*`。这类依赖与应用的签名者不同是正常的，不再因不同签名而报低优先级候选。其他有效但非 Microsoft 签名的运行库、未签名/无效/未知运行库仍保留。
- **优先级**：
  - 启动 EXE 签名有效，命中内置名单的 DLL 未签名或签名无效：**高**。
  - 仅命中内置名单，这些 DLL 的签名都有效但签名者与启动目标不同：**低**（仍保留线索，便于发现不同作者或被冒用的签名副本；签名一致者已在上一步省略）。
  - 其他内置名单命中，包括签名未知：**中**。
  - 用户通过 `--watch-dll` 追加的名称命中：**中**（不要求导入）。
- 规则不是定罪；重点核对 DLL 的签名者、版本信息、文件哈希、创建时间、来源目录写权限和软件安装清单。2026-12-25 在本机只读实测中，加入同签名省略后内置名单 `HUNTER-DLL-002` 由 5 条降为 0 条，通用导入同名 `HUNTER-DLL-001` 由 19 条降为 7 条；剩余候选仍是同名或同厂商之外的签名关系，不能只凭本工具判定恶意。

## 查看或扩展名单

```powershell
.\hunter-cli.exe watchlist
.\hunter-cli.exe watchlist --format json
.\hunter-cli.exe scan --watch-dll custom.dll --filter dll_watch --format json
```

桌面端和 CLI 扫描默认合并内置名单；`--watch-dll` 只是追加，不会关闭内置名单。用户名称同样要求是纯文件名，不允许路径分隔符、通配符、NUL 或过长名称。

## 参考来源

- [360：银狐木马终于还是对微信下手了（2025-11/12）][360]
- [银狐应急复盘：伪装 Telegram 的“白加黑”银狐木马（2026-07，信息安全知识库转载）][curl]
- [亚信安全：银狐木马 10 月新变种（2025-11）][libcef]
- [微步在线：银狐十一月总结（2025-12）][tb]
- [奇安信天穹沙箱：典型样本总结与 IOC 收集第二期（2026-08）][qax]
- [火绒安全：层层伪装 暗藏玄机——银狐木马借正规驱动静默接管你的电脑（2026-07）][hr]
- [瑞星：HTTPS 隧道里的银狐（2026-07）][rs]
- [奇安信攻防社区：“白+黑”多层伪装下的银狐攻击活动分析（2026-10）][qax_bbs]
- [安天 CERT：仿冒 FinalShell 的游蛇（银狐）技战术追踪（2025-09）][antiy09]
- [安天 CERT：多层隐匿载荷解密与驱动级致盲对抗手法分析（2025-11）][antiy11]

[360]: https://news.safe.360.cn/n/12824.html
[curl]: https://www.gm7.org/archives/126089
[libcef]: https://www.asiainfo-sec.com/about/news/detail-7816.html
[tb]: https://threatbook.cn/threatbookNews/cd937367-e79f-4591-a397-385db111683b
[qax]: https://sandbox.qianxin.com/blog/tq/2026/08/05/tq-sandbox-hvv-2026-summary-2/
[hr]: https://huorong.cn/document/tech/vir_report/2021
[rs]: https://rayblog.rising.com.cn/2026/07/https%e9%9a%a7%e9%81%93%e9%87%8c%e7%9a%84%e9%93%b6%e7%8b%90%ef%bc%9a%e4%b8%80%e6%ac%a1doh%e9%9a%90%e8%94%bd%e9%80%9a%e4%bf%a1%e6%9c%a8%e9%a9%ac%e7%9a%84%e5%85%a8%e9%93%be%e8%b7%af%e5%88%86%e6%9e%90/
[qax_bbs]: https://mdr.skyeye.qianxin.com/forum/share/5074
[antiy09]: https://www.antiy.com/response/SwimSnake_Analysis_202509.html
[antiy11]: https://m.antiy.cn/research/notice%26report/research_report/SwimSnake_Analysis_202511.html
