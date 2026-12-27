# 架构

## 工作区

```text
crates/
  hunter-core/      只读采集、路径/命令解析、PE 读取、文件探测、规则和报告模型
  hunter-ai/        独立上下文脱敏、OpenAI 兼容客户端、引用核对
  hunter-cli/       终端界面（二进制名 hunter-cli）
  hunter-desktop/   GPUI Kit 桌面界面（二进制名 hunter）
```

`hunter-core` 不依赖 GPUI、HTTP 客户端或用户界面。`hunter-ai` 只消费已经生成的报告，输出是独立的 `Advice`，不能回写 `ScanReport`。CLI 与桌面端共用报告 JSON 格式 `schema_version = 1`。

## 数据流

1. **采集**：平台适配器只描述已注册的启动项，返回 `StartupEntry`、采集器事实（例如 `task.hidden`）和 `Coverage`。
2. **编号**：`scan_with` 统一赋予 `E0001`、`F0001` 编号，使事实和线索可以互相引用。
3. **分析**：对每个启动目标做路径事实探测，静态读取 PE 导入表、同目录 DLL、离线签名和目录可写性。单次扫描内按规范化路径缓存路径探测、PE 解析和签名结果，并按父目录缓存同目录文件列表；同目录 DLL 候选的 PE 和签名检查也会复用缓存。
4. **规则**：`rules::evaluate` 只根据事实组合产生带规则 ID 的 `Finding`；规则集版本随报告保存。
5. **呈现**：CLI 输出表格/JSON/Markdown；桌面端用纯函数视图模型得到筛选后的行和详情；AI 上下文由 `hunter-ai` 单独构造。

用户输入、AI 建议和规则证据是三个独立层。AI 引用核对只检查“编号是否在发送上下文中出现过”，并不证明模型的说法正确。

## 安全约束

- 不执行启动项、命令行片段或计划任务动作，不通过 shell/PowerShell 展开发现的内容。
- PE 解析器只读字节并检查边界，不把文件映射为模块。任务 XML 先按 BOM、无 BOM 的 UTF-16 特征或 XML 编码声明解码（UTF-8/UTF-16/常见声明编码），再交给不解析外部实体的 `roxmltree`；无法解码时保留覆盖缺口。任务名统一为带前导反斜杠的路径，并记录真实来源；`rundll32`/`regsvr32` 的相对模块参数按宿主目录解析；COM Handler 的 `ClassId` 只读查询 `HKCR\CLSID\...\InprocServer32`/`LocalServer32`，解析出的组件作为动作目标接受常规 PE 与签名检查。
- 权限检查只用属性读取和目录枚举；不修改 ACL、不写权限探针、不静默提权。Windows 桌面端扫描本机需要管理员权限；仅在用户点击原扫描按钮且当前非管理员时，通过系统 UAC 请求启动一个只读扫描实例；取消或失败不扫描。CLI 不自动请求提权。
- 唯一主动调用系统工具的回退是 Windows 任务枚举中的固定参数 `schtasks.exe /Query /XML`，带 `CREATE_NO_WINDOW`，不执行任务内容。
- WinVerifyTrust 使用 `WTD_CACHE_ONLY_URL_RETRIEVAL`、`WTD_REVOCATION_CHECK_NONE`、`WTD_REVOKE_NONE`，不在扫描时访问网络。嵌入签名缺失或无效时，只读查询系统 Catalog 并再次用 WinVerifyTrust 验证；同一文件命中多个 Catalog 时逐个尝试直到找到有效签名。Catalog 签名的 Windows 组件可得到有效 Microsoft 签名。无法判定的结果为未知；只有明确的无效/未签名才输入 DLL 规则。
- 来自系统的文本在终端、Markdown 和 GUI 中均经过控制字符清理，避免终端转义注入。

## 桌面端

`HunterApp` 是 GPUI `Entity`，用 `Render` 构造界面。持久状态包括报告、选中项、筛选器、输入框状态、AI 预览/建议及任务代次；瞬时界面元素通过 `RenderOnce` 组件和普通 `div` 组合。

- 扫描使用 `cx.background_spawn`，完成时通过 `WeakEntity` 更新界面。取消扫描会增加代次并设置取消标记，即使后台读取稍后结束，旧结果也不会写入。
- AI 请求同理，使用独立代次和 `AtomicBool`；取消后忽略旧响应，且输入变化会使旧预览失效。
- 列表使用 GPUI `uniform_list` 虚拟化；行是带可访问名称的按钮角色，可通过键盘/辅助技术定位。
- 使用 GPUI Kit 的 `Button`、`Input`、主题和图标资源，不引入 WebView 或 JavaScript 扩展运行时。
- 无 GPU 的视图模型测试验证筛选/排序/详情；无头窗口测试验证真实 GPUI 控件交互。

## 扩展点

- 新启动来源：实现一个返回 `CollectedEntry` 与 `Coverage` 的采集器。
- 新规则：先定义可观测事实，再在 `rules` 中组合；每条规则应配正例、正常反例和证据不足反例，并更新 `RULESET_VERSION`。
- 新 AI 提供方：保留 `hunter_ai::ask` 的输入输出边界和“无工具”约束，建议输出继续引用已提供的事实编号。
- 新界面：保持核心报告格式，不把平台采集或规则逻辑放进 UI。
