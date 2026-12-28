# 规则与事实

规则集版本：`2026.12.10`，规则实现版本：`1`。优先级 `high / medium / low / info` 表示人工核对顺序，不是恶意概率。

## 检查能力概览

| 需求 | Hunter 的事实依据 |
|---|---|
| 隐藏文件 | 只看启动目标文件自身：Windows 文件带隐藏/系统属性，或 Linux 目标名带点前缀，命中时按**高优先级线索**处理。目录隐藏不参与，`AppData`、`ProgramData` 以及 `~/.config`、`~/.local` 等祖先不算。受保护系统包/组件路径、登录环境点文件和 `--exclude-hidden` 路径会排除，只保留为非线索事实。 |
| 文件夹拒绝访问 | 对发现的启动目标和所在目录做只读探测；区分不存在、拒绝访问和其他错误。读不到的位置同时进入覆盖清单。 |
| Temp 自启动 | 展开环境变量并跟随符号链接/目录联接点后，目标落在系统或用户临时目录。 |
| 白加黑 / 同目录 DLL | 读取 PE 导入表和延迟导入表；若同目录存在同名 DLL，报告遮蔽候选和签名状态。自动携带[15 项内置银狐/游蛇白加黑关注名单](dll-watchlist.md)，同目录出现名单内同名 PE 即告警（不要求出现在导入表），可用 `--watch-dll` 继续追加。与启动目标同签名者的有效 DLL、有效 Microsoft 签名的 VC++/UCRT 运行库按正常依赖省略；仅名称命中不代表恶意或已加载。 |
| 计划任务 | 展示隐藏、高权限、重复触发器、脚本宿主、编码命令和目标路径。只对事实组合给出线索；Microsoft 内置任务基线会核验真实任务来源、动作组件位置和有效 Microsoft 签名（含系统目录 Catalog 签名），并解析 COM Handler 的组件；未通过核验的任务仍保留为候选。 |
| Windows 根目录中的非系统可执行程序 | 只列出实际存在、角色为可执行程序且**直接位于 Windows 根目录**（`%SystemRoot%` 这一层，如 `C:\Windows\app.exe`）的非 Microsoft 系统签名目标。不包含 `System32`、`SysWOW64`、`WinSxS`、`Windows\Temp` 等子目录，也不把脚本、DLL/模块、命令、目录或缺失目标算进去。签名有效且签署者为 `Microsoft Corporation`、`Microsoft Windows`、`Microsoft Windows Publisher` 或 `Microsoft Windows Software Compatibility Publisher` 的系统基线（如 `C:\Windows\explorer.exe`）不列出；非 Microsoft 签名、未签名/无效/未知文件仍列出。桌面端和 CLI 均有筛选。 |

## 规则目录

| 规则 | 默认优先级 | 触发事实 | 关键限制 |
|---|---|---|---|
| `HUNTER-HIDDEN-001` | 高 | `path.hidden` | 目标文件自身带 Windows 隐藏/系统属性，或 Unix 目标名的点前缀时按高优先级线索处理。目录隐藏不参与。系统包/组件存储、登录环境点文件和 `--exclude-hidden` 路径会产生 `path.hidden_excluded` 信息事实而不触发本规则。高优先级不等于恶意确诊。 |
| `HUNTER-ACCESS-001` | 中 | `path.denied` | 只确认当前权限读不到；不推断文件是否存在或是否恶意。 |
| `HUNTER-TEMP-001` | 中 | `path.temp` | 按原始路径与规范化后的最终路径判断，避免只做字符串匹配。 |
| `HUNTER-TEMP-002` | 高 | `path.temp` + `path.hidden` | 隐藏目标文件位于临时目录；目录隐藏不会产生 `path.hidden`，因此不会仅因祖先目录隐藏触发。正常安装器/便携工具仍可能命中。 |
| `HUNTER-DLL-001` | 中/高/低 | `dll.sibling(imported=true)` 且非内置名单命中 | 签名启动程序旁出现无效/未签名同名 DLL 时为高；全部有效时降为低。只说明“遮蔽候选”，不说明实际加载。与启动目标同为有效签名且签名者一致的 DLL、有效 Microsoft 签名的 VC++ 运行库不列入。Windows 系统目录中的普通导入不报告，除非名称在用户显式关注名单中。 |
| `HUNTER-DLL-002` | 中/高/低 | `dll.sibling(watched=true)`，内置名不要求 `imported` | 内置 15 项公开银狐/游蛇白加黑 DLL 名称，或 `--watch-dll` 追加名称。仅名称和同目录 PE 候选，不代表已加载或恶意；与启动目标同签名者或有效 Microsoft 签名的 VC++ 运行库不列入；剩余内置名全部签名为有效时降为低，启动 EXE 签名有效且内置同名 DLL 未签名/无效时为高。 |
| `HUNTER-TASK-001` | 中/高 | 任务事实 + 路径事实的组合 | 见下文。只有真实来源和动作证据通过核验的 Microsoft Windows 内置任务、受信任 Microsoft 隐藏更新任务，才把隐藏+高权限按基线处理；强组合（编码命令、临时路径等）仍会触发。 |
| `HUNTER-TASK-002` | 低 | `task.hidden` 且没有更强组合 | 不用于通过真实来源、动作组件位置和有效 Microsoft 签名核验的 `\Microsoft\Windows\...` 内置任务，以及满足作者、命名空间和动作证据的 Microsoft 隐藏更新任务。 |

## 平台采集范围

Windows 采集：HKLM/HKCU 的 Run、RunOnce、策略 Run 及 32/64 位视图；同一位置、值名和展开命令仅在视图间重复时合并为一条，并把 `metadata.registry.view` 记为 `64,32`。另外采集启动文件夹（解析 `.lnk` 目标）、Winlogon Shell/Userinit/Taskman、自动启动的 Win32 服务及 `ServiceDll`，以及任务计划程序任务。任务名统一为带前导反斜杠的路径，并记录真实来源（`task.source`、`task.source_relative`）；`rundll32`/`regsvr32` 的相对模块参数按宿主目录解析；COM Handler 的 `ClassId` 会只读解析注册表中的 `InprocServer32`/`LocalServer32` 组件并加入动作目标。任务 XML 按字节读取，识别 UTF-8（含 BOM）、UTF-16LE/UTF-16BE（含 BOM 或无 BOM）以及 XML 声明中的常见编码（如 Windows-1252、GBK）；只有确实无法解码或 XML 损坏的文件才保留 `scheduled-tasks` 覆盖缺口。普通用户无法列举 `System32\Tasks` 时，会回退到 `schtasks.exe /Query /XML` 枚举当前权限可见的任务，并保留“仍可能不完整”的说明；桌面端可通过原扫描按钮的 UAC 提权重试以读取更多任务。

Linux 采集：系统与当前用户的 systemd 服务、定时器、socket/path 激活单元（读取 wants/requires 链接和 drop-in），XDG 自启动项，系统/用户 crontab 与 cron.d，rc.local，SysV `S*.d` 启动链接。仅采用只读文件访问，不执行发现的命令。

## 隐藏文件与排除范围

- 只有启动目标**文件自身**带 `FILE_ATTRIBUTE_HIDDEN` / `FILE_ATTRIBUTE_SYSTEM`（Windows），或目标文件名以 `.` 开头（Unix），才会产生 `path.hidden` 并命中高优先级 `HUNTER-HIDDEN-001`。
- 不再检查祖先目录是否带隐藏属性。`AppData`、`ProgramData`、`WindowsApps`、`~/.config`、`~/.local` 等目录即使自身隐藏，也不会让其中的可见目标文件命中隐藏规则。
- 命中内置或自定义排除范围时，仍保留 `path.hidden_excluded` 信息事实、隐藏原因和排除原因，便于审计，但不产生隐藏线索。
- 内置排除路径：
  - `%ProgramFiles%\WindowsApps`、`%ProgramFiles(x86)%\WindowsApps`、`%ProgramW6432%\WindowsApps`：Microsoft Store 受保护应用包。
  - `%SystemRoot%\WinSxS`、`%SystemRoot%\System32\DriverStore\FileRepository`：Windows 组件和驱动存储。
  - 文件名恰为 `.profile`、`.bash_profile`、`.bash_login`、`.bashrc`、`.zprofile`、`.zshrc`、`.zlogin`、`.xprofile`、`.xinitrc`、`.xsession`、`.xsessionrc` 的登录环境点文件。
- CLI 通过可重复的 `--exclude-hidden PATH` 追加文件或目录；目录表示整个子树。不内置整目录排除 `%SystemRoot%\System32`、`AppData`、`ProgramData` 或临时目录，避免覆盖合法排查范围。
- 排除仅基于物理路径；解析符号链接/联接点后的最终路径也会参与匹配。

## DLL 检查

1. 只对 `executable` 或 `module` 角色且实际存在的文件读取 PE；文件最大 128 MiB。
2. 解析常规导入表和延迟导入表。解析失败保留为 `pe.unreadable`，不会当作“干净”或“可疑”。
3. 枚举目标文件所在目录这一层的直接普通文件（不递归、不搜索 PATH），候选自身必须是大小不超过 128 MiB 且可解析的 PE。
4. 两类匹配：
   - **导入同名**：启动 EXE 的普通/延迟导入名与同目录实际 PE 基名相同，产生 `HUNTER-DLL-001`。
   - **关注名单**：内置名单来自公开银狐/游蛇报告的侧加载 DLL 名称（见 [内置名单](dll-watchlist.md)）；`--watch-dll` 追加用户名称。只要同目录实际存在同名 PE 即命中 `HUNTER-DLL-002`，不要求出现在导入表；被导入且也命中内置名单时只保留 `HUNTER-DLL-002`，不重复报 `HUNTER-DLL-001`。
5. 内置与自定义关注名称均必须是纯文件名，大小写不敏感并去重；路径分隔符、通配符、NUL 和过长输入被忽略。`hunter-cli watchlist` 可查看完整名单。
6. Windows 目录树抑制：如果启动目标自身位于 Windows 目录树（含 `System32`、`WinSxS` 等子目录），只保留用户显式 `--watch-dll` 名称对应的候选；内置名单不覆盖该抑制，避免系统目录正常 DLL 噪声。这与下面的 Windows 根目录清单是两套独立判定。
7. 签名检查是离线 Authenticode 文件验证：先检查嵌入签名，缺失或无效时再尝试系统目录签名（Catalog）；同一文件命中多个 Catalog 时逐个验证，任一有效即可。状态为 `valid`、`unsigned`、`invalid`、`unknown`。`invalid` 可能包括证书过期、显式不信任或离线无法验证等情况，不要把它等同于“文件被篡改”。签名有效时同时提取主要签署者显示名（`signer`）和叶子签名证书的 SHA-256 指纹（`signer_cert_sha256`）；`pe.signature` 的 `data` 另记录 `microsoft_install_location` 供任务基线判断，`dll.sibling` 的 `data` 记录签署者与指纹供审计。
8. 同签名省略：对当前启动目标与每个候选 DLL，只有双方都 `valid` 时才比较签署者身份。叶子证书 SHA-256 相同，或签署者显示名规范化后相同（忽略大小写、连续空白和名称末尾句点），即视为签名一致，直接跳过该候选：不生成 `dll.sibling` 事实、不进入 `HUNTER-DLL-001/002`、也不计入 Dll 筛选。任一方不是 `valid`，或无法取得比较所需的身份信息时，不会省略。相同显示名的续期证书也会省略；仅有相同显示名但证书不同时仍要求两份签名都验证有效。
9. Microsoft VC++ 运行库基线：候选 DLL 签名有效、签署者属于 Microsoft 发布者（`Microsoft Corporation`、`Microsoft Windows`、`Microsoft Windows Publisher` 或 `Microsoft Windows Software Compatibility Publisher`），且文件名属于 VC/UCRT 运行库时，按正常依赖省略，不生成 `dll.sibling` 事实。覆盖 `api-ms-win-crt-*.dll`、`ucrtbase.dll`、`msvcp_win.dll`，以及带版本号的 `vcruntime*`、`msvcp*`、`msvcr*`、`concrt*`、`vcomp*`、`vccorlib*` DLL。这个判断不要求它与启动 EXE 同签名者，也不要求名称在内置关注名单中；签名无效、未签名或签署者不是 Microsoft 的同名文件不会被省略。
10. `HUNTER-DLL-002` 优先级：启动 EXE 签名有效且命中内置名单的 DLL 为 `unsigned`/`invalid` 时高；仅内置名单命中且这些 DLL 全部 `valid` 时低；其余（含 `unknown` 或任一名称为用户追加）为中。已被同签名或 VC++ 运行库基线过滤的候选不参与分级。`HUNTER-DLL-001` 仍按 EXE 与导入同名 DLL 的签名分级。
11. `path.parent_writable` 在 Unix 上按当前有效用户/组与目录权限推导；Windows 上没有不写入目录就能可靠实现的通用推导，因此不生成该事实。规则不依赖它做硬性升级。

名称命中不等于侧载确实发生。合法软件可以携带同名且签名的 `libcef.dll`、`libcurl.dll`、`assimp-vc142-mt.dll` 等；攻击者也可以使用不在名单中的随机名称。需要核对 DLL 的签名者、哈希、安装来源和实际加载链。

## Windows 根目录可执行程序

- `path.windows_dir` 用于 `windows_dir` 清单、桌面端“Windows 根目录非系统程序”筛选及对应计数，只在目标同时满足以下条件时生成：
  1. 目标路径直接位于 `%SystemRoot%` 这一层（原始路径或解析后的规范路径的父目录等于 Windows 根目录）；
  2. 启动目标角色为 `executable`；
  3. 目标实际存在且不是目录。
- 系统基线过滤：对根目录可执行程序做离线 Authenticode 验证。若签名有效且签署者显示名规范化后为 `microsoft corporation`、`microsoft windows`、`microsoft windows publisher` 或 `microsoft windows software compatibility publisher`（忽略大小写、连续空白和末尾句点），视为 Windows 自身基线程序，**不生成 `path.windows_dir`**。例如 `C:\Windows\explorer.exe`（签署者 `Microsoft Windows`）不再被计入或出现在筛选结果中，但它的原始启动项和 `pe.signature` 事实仍保留在完整清单。
- 非 Microsoft 有效签名、未签名、签名无效、签名未知或无法取得签署者身份的直接根目录可执行程序仍会列出，供人工核对。该过滤只影响 `path.windows_dir` 清单事实，不会把同名或其他 Microsoft 签名文件从其所在启动项的线索中整体移除。
- 不包含 `System32`、`SysWOW64`、`WinSxS`、`Windows\Temp` 等任何子目录中的文件；也不包含脚本、DLL/模块、命令、目录或缺失目标。只有 Windows 根目录（通常是 `C:\Windows`，以环境变量 `SystemRoot`/`WINDIR` 为准）的直接子文件才算。
- 该事实是清单/筛选信息，本身不产生风险线索。它与 DLL 检查中的“Windows 目录树抑制”不同：后者仍覆盖整个目录树内的目标，用来压低系统 DLL 噪声，不会因为本清单只列根目录而放宽。

## Microsoft 任务基线

任务名统一规范为带前导反斜杠的路径。基线不再只看名称前缀，而是同时核验真实来源和动作证据。

### Windows 内置任务

隐藏任务同时满足以下条件时，才不生成 `HUNTER-TASK-002`，并把隐藏+高权限等弱组合按基线处理：

1. 规范任务路径位于 `\Microsoft\Windows\` 命名空间。
2. 来源可核验：
   - 直接读取 `System32\Tasks` 时，`task.source=tasks_directory`，且 `task.source_relative` 与实际任务路径一致并位于 `\Microsoft\Windows\`；
   - 通过 `schtasks` 回退导出时，`task.source=schtasks`，任务名来自任务计划程序注册路径。
   - 缺少来源、来源未知或 XML 的 `<URI>` 与实际文件路径不一致时，不按基线处理。
3. 动作证据完整：
   - 每个可执行/模块目标都有匹配的 `pe.signature` 事实，签名全部为 `valid`、签署者为 Microsoft 发布者，且 `pe.signature.microsoft_install_location` 为真；
   - 系统目录中通过 Catalog 签名的 Windows 组件也会被识别为有效 Microsoft 签名；
   - `rundll32`/`regsvr32` 的相对模块参数按宿主可执行文件目录解析后再核验；
   - 每个 `ComHandler` 的 `ClassId` 都从 `HKCR\CLSID\...\InprocServer32` 或 `LocalServer32` 解析到实际存在的组件，并作为动作目标接受同样的签名与位置核验；未解析或解析数量不一致时不按基线处理。
   - 使用 PowerShell、cmd、wscript、cscript、mshta 等脚本宿主或命令解释器的任务不按此基线处理，避免只验证解释器本身而忽略其脚本参数。
4. 强指标仍优先：编码命令、临时路径、可写目录脚本等组合仍会触发 `HUNTER-TASK-001`。

### Microsoft 隐藏更新任务

- 任务路径位于 `\Microsoft\` 命名空间，来源与上述规则一致；
- `task.author` 规范化后以 `Microsoft` 开头；
- 动作目标（含已解析的 COM Handler 组件）全部为有效 Microsoft 签名且位于 Microsoft 安装目录；
- 不使用脚本宿主或命令解释器；
- 同样只抑制“隐藏”等弱事实，不抑制编码命令、临时路径等强组合。

基线不改变 `pe.signature` 事实或任务的 PE 检查；被判定为基线的任务仍出现在完整启动项清单中。未通过来源或动作证据核验的任务仍保留为候选，不会仅因名称位于 Microsoft 路径下而被豁免。

## 注册表视图去重

- 读取 HKCU/HKLM 的 Run、RunOnce、策略 Run 的 32/64 位视图时，注册表重定向常让同一值在两个视图都出现。
- 如果两个条目的注册表位置、值名和展开后的命令都相同，只保留一条，并把 `metadata.registry.view` 合并为 `64,32`（或实际读到的视图）；命令不同则分别保留。
- 合并只影响重复计数，不改变采集覆盖的 `checked` 原始读取数；注册表修改仍不做任何写入。

## 计划任务组合

采集事实：

- `task.hidden`：`Settings/Hidden = true`。
- `task.high_privilege`：任一元 principal 的 `RunLevel = HighestAvailable`。
- `task.repetition`：存在不超过 15 分钟的重复间隔。
- `task.encoded_command`：PowerShell 的 `-EncodedCommand`、常见缩写或 `FromBase64String`。仅解码为 UTF-16LE/UTF-8 文本供查看，绝不执行。
- `task.action_script_host`：动作使用 PowerShell、cmd、wscript、cscript、mshta 或常见脚本解释器。

组合规则：

- 隐藏 + 临时目录/编码命令，或非内置任务隐藏 + 高权限/脚本宿主/可写目录：形成组合线索；前者通常为高。
- 高权限 + 编码命令或临时目录：形成组合线索。
- 高频重复 + 编码命令/临时目录，或高频重复 + 可写目录中的脚本：形成组合线索。
- 高权限 + Windows 目录树之外可写目录中的脚本：形成组合线索。

内置任务判定不再只看 `\Microsoft\Windows\...` 路径：它要求真实任务来源与规范路径一致，动作目标（包括 COM Handler 解析出的组件）全部具有有效 Microsoft 签名并位于 Microsoft 安装目录；`\Microsoft\...` 隐藏更新任务还要求 Microsoft 作者。路径和作者可被伪装，因此未通过来源或动作证据核验的任务仍会保留为候选；基线只抑制弱事实组合，不抑制临时路径或编码命令等强指标，且仍然会出现在清单与筛选中。

## 覆盖与反例

- Windows 的 `C:\Users\<用户>\AppData`、`ProgramData`、`Program Files\WindowsApps` 等目录常由系统或安装器设置为隐藏，是普通应用数据/安装位置，不表示启动目标隐藏或异常。指向其中的可见启动目标不会命中 `path.hidden`；目录隐藏完全不参与规则。目标文件自身隐藏时，只有位于上述内置/自定义排除范围才降级为 `path.hidden_excluded`。
- Linux 的点前缀是配置惯例；目标位于 `~/.config/autostart`、`~/.local/share` 等目录不会被当成隐藏目标。规则不检查祖先目录，只检查目标文件名是否以 `.` 开头。
- 扫描前无法读取的来源不会产生条目，但会进入 `coverage`，状态为 `partial` 或 `unavailable`。桌面端横幅、CLI 覆盖表和退出码 `3` 都使用这些缺口。
- 任务定义以字节读取并识别 UTF-8、UTF-16LE/UTF-16BE 及 XML 声明中的常见编码；任务 XML 损坏或编码确实无法识别时仍进入 `scheduled-tasks` 覆盖缺口，不会当作空任务或正常任务略过。
- 不存在的目标只产生 `path.missing`，不等于劫持。
- 已禁用计划任务不作为启动项。
- 系统目录中的 DLL 同目录导入为正常布局，不产生噪声线索。
- 任务动作缺失或被拒绝访问会保留缺失/拒绝事实；当前规则不单凭动作缺失判为异常。

新增规则时请同时更新本文件、`RULESET_VERSION` 和夹具正反例。
