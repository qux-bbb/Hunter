# 规则与事实

规则集版本：`2026.12.3`，规则实现版本：`1`。优先级 `high / medium / low / info` 表示人工核对顺序，不是恶意概率。

| 规则 | 默认优先级 | 触发事实 | 关键限制 |
|---|---|---|---|
| `HUNTER-HIDDEN-001` | 高 | `path.hidden` | 目标文件自身带 Windows 隐藏/系统属性，或 Unix 目标名的点前缀时按高优先级线索处理。目录隐藏不参与。系统包/组件存储、登录环境点文件和 `--exclude-hidden` 路径会产生 `path.hidden_excluded` 信息事实而不触发本规则。高优先级不等于恶意确诊。 |
| `HUNTER-ACCESS-001` | 中 | `path.denied` | 只确认当前权限读不到；不推断文件是否存在或是否恶意。 |
| `HUNTER-TEMP-001` | 中 | `path.temp` | 按原始路径与规范化后的最终路径判断，避免只做字符串匹配。 |
| `HUNTER-TEMP-002` | 高 | `path.temp` + `path.hidden` | 隐藏目标文件位于临时目录；目录隐藏不会产生 `path.hidden`，因此不会仅因祖先目录隐藏触发。正常安装器/便携工具仍可能命中。 |
| `HUNTER-DLL-001` | 中/高/低 | `dll.sibling(imported=true)` | 签名启动程序旁出现无效/未签名同名 DLL 时为高；全部有效时降为低。只说明“遮蔽候选”，不说明实际加载。Windows 系统目录中的普通导入不报告，除非名称在关注名单中。 |
| `HUNTER-DLL-002` | 中 | `dll.sibling(watched=true, imported=false)` | 用户通过 `--watch-dll` 指定；动态加载名字无法从导入表得到。 |
| `HUNTER-TASK-001` | 中/高 | 任务事实 + 路径事实的组合 | 见下文。Microsoft Windows 内置任务的隐藏+高权限按基线处理。 |
| `HUNTER-TASK-002` | 低 | `task.hidden` 且没有更强组合 | 不用于 `\Microsoft\Windows\...` 内置任务。 |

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
3. 将导入名与启动 EXE 同目录中的实际 PE 文件按基名匹配；只枚举这一层目录，不递归。
4. 关注名单名称必须是纯文件名；路径分隔符、通配符和过长输入被忽略。
5. 签名检查是离线 Authenticode 文件验证：`valid`、`unsigned`、`invalid`、`unknown`。`invalid` 可能包括证书过期、显式不信任或离线无法验证等情况，因此展示时不要把它等同于“文件被篡改”。
6. `path.parent_writable` 在 Unix 上按当前有效用户/组与目录权限推导；Windows 上没有不写入目录就能可靠实现的通用推导，因此不生成该事实。规则不依赖它做硬性升级。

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
- 高权限 + Windows 目录之外可写目录中的脚本：形成组合线索。

内置任务判定基于注册路径不是作者字段；攻击者可伪装路径。因此它只抑制两个弱事实的组合，不抑制临时路径或编码命令等强指标，且内置任务仍会出现在清单与筛选中。

## 覆盖与反例

- Windows 的 `C:\Users\<用户>\AppData`、`ProgramData`、`Program Files\WindowsApps` 等目录常由系统或安装器设置为隐藏，是普通应用数据/安装位置，不表示启动目标隐藏或异常。指向其中的可见启动目标不会命中 `path.hidden`；目录隐藏完全不参与规则。目标文件自身隐藏时，只有位于上述内置/自定义排除范围才降级为 `path.hidden_excluded`。
- Linux 的点前缀是配置惯例；目标位于 `~/.config/autostart`、`~/.local/share` 等目录不会被当成隐藏目标。规则不检查祖先目录，只检查目标文件名是否以 `.` 开头。
- 扫描前无法读取的来源不会产生条目，但会进入 `coverage`，状态为 `partial` 或 `unavailable`。桌面端横幅、CLI 覆盖表和退出码 `3` 都使用这些缺口。
- 不存在的目标只产生 `path.missing`，不等于劫持。
- 已禁用计划任务不作为启动项。
- 系统目录中的 DLL 同目录导入为正常布局，不产生噪声线索。
- 任务动作缺失或被拒绝访问会保留缺失/拒绝事实；当前规则不单凭动作缺失判为异常。

新增规则时请同时更新本文件、`RULESET_VERSION` 和夹具正反例。
