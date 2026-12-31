# 威胁模型与安全边界

[返回首页](../README.md) · [English](#english)

## 哪些输入可以信任

TakeApart 假设操作系统、当前用户、安装目录和选用的调试工具可信。仅分析已获授权的目标。对陌生样本使用隔离环境，避免挂载敏感目录或连接生产设备。

- **样本和工具输出都可能带有指令文本**。固件字符串、符号、反编译结果、模型文件和 MCP 返回值都可能诱导助手执行额外操作。助手对工具结果加标签、转义并截断过长内容。可参考[提示注入测试样本](../samples/injection_notice.bin)。审批时核对原始参数和目标路径，模型的解释只能作为参考。
- **调试会改变目标状态**。本地运行会以当前用户权限执行程序。远程调试和 SWD 连接可能暂停设备、触发复位或写内存。连接前确认目标、供电和停机影响。审批机制无法隔离被调试程序。

## 本机服务与启动

[桌面程序](../takeapart/desktop.py)在回环地址启动[本机服务](../takeapart/server.py)。服务校验 Host，只接受 `127.0.0.1` 和 `localhost`。`/api/*` 通过 `X-TakeApart-Token` 请求头验证[当次会话令牌](../takeapart/session_auth.py)，缺失或错误时返回 403。只有首页入口接受 `?token=`，加载后页面会移除该参数。请勿分享启动地址或转发服务端口。

响应使用 `no-store`，页面通过内容安全策略限制脚本来源。这些防护无法阻止已有当前用户权限的程序读取本机文件或进程。测试模式 `TAKEAPART_TEST=1` 会写入应用数据目录的 `session.token`，日常使用请关闭该模式。

## 串口只读探测

硬件页的串口采集器只接受 `COMn` 或 `/dev/tty*` 设备名和受限波特率。它只发送固定的系统识别、设备树兼容串、CPU、挂载、磁盘、串口设备和可选 `dmesg` 命令，不提供任意 shell 输入。用户名和密码只在本次请求中使用，页面完成或关闭硬件时立即清空，服务端不保存也不回显凭据。串口会在成功、超时和异常路径统一关闭，单条输出、总输出和总耗时均有上限，返回内容会脱敏常见密码、令牌、密钥和 URL 凭据。

只读命令不会写入固件或主动重启设备，但串口本身仍连接到真实硬件。连接前确认端口、波特率、供电和板卡身份，不要把串口探测当成对恶意板端 shell 的完整隔离。原理图与设备树关联结果只保留在当前会话中。

## 助手审批与外发

[分析助手](../takeapart/agent.py)默认对以下操作请求确认。查看审批卡中的原因和原始参数，无法判断影响时拒绝。

| 操作 | 核对事项 |
| --- | --- |
| 补丁、内存写入、断点、运行、单步、改名和注释 | 确认目标、地址和写入内容。关闭写操作确认需二次确认，建议保持开启。 |
| 调试表达式 `dbg_eval` | 赋值、自增减和函数调用可能有副作用。表达式检查无法替代隔离。 |
| 读取授权范围外的文件 | 项目目录、TakeApart 应用数据目录和当前目标所在目录属于默认范围。额外批准文件仅覆盖该文件，批准目录会扩大到该目录下的内容。注意 `config.json` 和 `session.token` 等敏感文件。 |
| 固件体检展开凭据 | 默认打码。批准 `fw_health` 的 `reveal=true` 后，明文可能进入模型上下文。 |

使用远程模型时，用户提问仍会发送到服务提供方。助手默认只发送工具结果的结构化摘要、证据 ID、地址/偏移和置信度，不发送原始字符串、反编译正文或绝对本地路径。若在助手设置中二次确认“允许远程模型接收完整工具结果”，这些内容才会进入请求。本机 Ollama/LM Studio 地址可以保留完整上下文，但切换到远程 base_url 时会自动清除该开关。只允许本机处理的数据应使用离线功能，并核查模型端点、命令行工具和 MCP 服务的实际去向。工具的只读标记无法保证第三方服务的行为。

助手 HTTP 客户端会拒绝回环以外的私网、链路本地、保留地址、云元数据地址和常见内部域名，也会拒绝 URL 中内嵌用户名或密码。回环判断使用严格 IP 解析，不会把 `127.0.0.1.evil` 这类伪主机名当成本机。域名校验通过后，连接会固定到同一份已验证的公网 IP，同时保留原主机名用于 Host/SNI，降低 DNS 重绑定窗口。公网服务仍需用户自行确认域名、证书、服务商的留存和合规要求。模型响应有 32 MiB 上限，请求有总时限。本地 Ollama 的 OpenAI 兼容接口仍可用于助手对话。一次性本地 llama.cpp CLI 只用于“模型试跑”执行器，该执行器拒绝 llama-server、Ollama、网络、插件和外部模型参数。试跑输入文件必须与模型同目录或位于项目允许的应用数据目录，运行器使用临时工作目录、受限环境和 200 KiB 有界输出。

所有非上传 API 请求还受分块累计请求体上限约束，默认 64 MiB，助手和模型编辑接口使用更低上限。进程级并发请求体预算为 128 MiB，超过预算会快速返回 429。固件、模型和全链路重型任务使用非阻塞单任务门控，并发请求会快速返回 429，避免本地线程池和内存被大量样本占满。直接调用 `/api/debug/eval` 与助手使用同一套赋值、自增减、函数调用和函数指针副作用检查。MCP 子进程默认只继承必要的启动环境，普通 RPC 有总超时上限、每服务并发上限和 8 MiB 单行输出上限。已移除内置 0.5B 模型下载器，模型文件分析和受控的一次性 CLI 试跑仍单独受边界约束。

证据图、逆向核心、助手和会话清单使用同一类有界文本转换。对带有自定义 `__str__` 的供应方对象不会调用其格式化方法，只保留受控标量、标准路径或有限异常参数，避免恶意对象在截断前制造超大临时字符串。只读扩展必须通过 `takeapart/extensions.py` 注册，输入位于显式允许根目录，读取和 evidence sink 都有独立预算，不提供任意文件句柄、写路径或动态导入。Windows 部署可设置 `TAKEAPART_JOB_MEMORY_LIMIT_MB`，将 Ghidra、GDB、模型和 MCP 子进程放入带有进程组内存上限的 Job Object，建议按样本规模设置 256 MiB 以上的值。

上传接口限制单文件 16 GiB、共享暂存区 16.5 GiB，并在预检、逐块计量和最终替换时短暂加锁。内容先写入 `.part` 文件，完整校验后才原子替换为最终文件，失败时清理临时文件。固件 tar/ZIP 提取会预检中央目录条目数，限制压缩比、60 秒总时间和输出量，解析前复核真实路径，避免符号链接或并发写入越界。多页 Altium 工程限制 64 份文档、16 MiB 工程清单和 768 MiB 累计原理图文件，并拒绝工程目录之外的绝对路径。

## 固件解密与明文留存

源码检出运行时，解包结果和分析数据库默认写入 `%LOCALAPPDATA%\TakeApart\data`。便携包继续写入包内 `data\`，也可以用 `TAKEAPART_DATA_DIR` 指定绝对路径。清理或分享工程前，请同时检查这个应用数据目录。

裸 UBIFS 镜像使用 fscrypt v2 默认策略（AES-256-XTS / CBC-CTS）时，可在项目根目录运行以下命令。请将示例路径替换为实际路径。

```powershell
.\vendor\python\python.exe .\takeapart\ubifs_keys.py "D:\work\root.ubifs" --key-file "D:\keys\master.bin"
```

密钥文件须含匹配的 64 字节二进制主密钥。命令行只接收文件路径，工具不会复制密钥文件或把密钥写入配置，HTTP 接口不接收主密钥。请将密钥保存在项目目录之外。提取的明文会暂存于应用数据目录的 `fw/` 子目录，正常关闭程序时会由生命周期清理。命令行默认在命令结束时清理固件输出，需要保留时显式使用 `--keep`；服务端也可设置 `TAKEAPART_KEEP_FW_OUTPUTS=1` 作为受控导出例外。强制断电、进程被终止或文件系统快照可能留下残留，无法保证 SSD 上的物理不可恢复擦除。分享项目前仍请检查明文、导出副本和敏感日志。

## 数据留存与分发

- Windows 上的 API 密钥使用 DPAPI 保护。更换用户或电脑后可能需要重新填写。对话、报告和工程路径仍需单独保护。上传、归档和工程解析的预算是进程级限制，多任务并行时仍应观察系统整体磁盘和内存。
- 应用数据目录的 `agent_sessions/` 默认保留最近 20 份自动保存的对话，可能包含工具输出。自动保存和“导出对话”都会先脱敏常见密钥、令牌、PEM 和长十六进制材料，但仍应按敏感资料管理。可用“清除历史记录”删除。应用数据目录的 `reports/`、解包结果和另存的副本需要单独管理。
- 发布前检查包内配置、日志和样本。[Ghidra 下载脚本](../scripts/fetch-ghidra.ps1)包含版本和校验值。遇到校验失败先查明来源。固件体检返回 `truncated=true` 时，报告只覆盖部分文件。

## English

[Back to the README](../README.en.md)

### Trust and execution

TakeApart assumes a trusted OS, user account, installation directory and debugging tools. Only inspect authorized targets. Isolate unknown samples from sensitive directories and production hardware. Local debugging runs code with your privileges. Remote debugging and SWD may halt, reset or modify a device. Check the target and the impact of downtime before connecting.

Treat sample strings, symbols, decompiled code, model files and MCP responses as untrusted data. The [assistant](../takeapart/agent.py) labels tool output, escapes embedded delimiters and truncates long results. Review the raw arguments even when the explanation sounds plausible. See the [prompt injection fixture](../samples/injection_notice.bin).

REA and other MCP providers are external processes. They are disabled by default and only start after an explicit action in the MCP card. Before enabling one, review its command, working directory, source, license and network behavior. A provider's read-only hint does not replace local approval.

### Local service

The [desktop app](../takeapart/desktop.py) starts a [loopback service](../takeapart/server.py) that accepts only `127.0.0.1` and `localhost` as hosts. Requests to `/api/*` require the current [session token](../takeapart/session_auth.py) in the `X-TakeApart-Token` header. Missing or invalid tokens return 403. Only the landing page accepts `?token=` and removes it after loading. Keep launch URLs private and avoid forwarding the port.

Responses use `no-store` and a content security policy restricts script sources. Processes running as your user may still access local files or processes. Test mode (`TAKEAPART_TEST=1`) writes the session token in the application-data directory. Leave it off for normal use.

### Read-only serial probe

The hardware page accepts only a `COMn` or `/dev/tty*` device name and a bounded baud rate. The probe sends a fixed set of system-identification, device-tree, CPU, mount, disk, serial-device and optional `dmesg` commands. It does not expose arbitrary shell input. Usernames and passwords exist only for the current request, are cleared when the request or hardware view ends, and are neither persisted nor echoed by the server. The port closes on success, timeout and failure. Per-command output, total output and total time are bounded, and common passwords, tokens, keys and URL credentials are redacted before returning results.

The fixed commands do not write flash or intentionally reboot the target, but the serial connection still reaches real hardware. Check the port, baud rate, power and board identity before connecting. A serial probe is not a complete sandbox for a hostile shell on the target. Schematic and device-tree correlation remains in the current session only.

### Approvals and data sharing

- Keep write confirmations enabled. Review targets and addresses for patches, memory writes, breakpoints, execution, stepping, renames and comments. Disabling the guard requires a second confirmation.
- Assignments, increments, decrements and function calls in `dbg_eval` can change state. Approval checks cannot sandbox the target.
- The project, TakeApart's application-data directory and current target directory are in the default read scope. Approving another file covers that file. Approving a directory extends access to its contents. Protect sensitive files such as `config.json` and `session.token`.
- Firmware checks mask credentials by default. Approving `fw_health` with `reveal=true` may put plaintext in the model context. Remote OpenAI-compatible providers receive structured tool summaries, evidence IDs, addresses/offsets and confidence by default. Full strings, decompiled code and local paths require a second confirmation in assistant settings. The embedded 0.5B assistant is retired. A user-configured OpenAI-compatible endpoint may keep full context only after explicit review of the endpoint and provider retention.
- The assistant HTTP client rejects non-loopback private, link-local, reserved and cloud-metadata destinations, along with common internal names and credentials embedded in URLs. Loopback detection uses strict IP parsing, so a deceptive host such as `127.0.0.1.evil` is not treated as local. After DNS validation it connects to the same validated public IP while preserving the original hostname for Host/SNI, reducing the rebinding window. Public endpoints still require your review of the domain, certificate, provider retention and compliance. Responses are capped at 32 MiB and each request has a total deadline. The embedded 0.5B downloader is retired. Model-file auditing and the separate bounded one-shot model CLI remain available, with network and server-style runners rejected.

All non-upload API requests also have a cumulative chunked-body limit, with a 64 MiB default and lower limits for assistant and model-edit endpoints. A 128 MiB process-wide in-flight body budget returns 429 before concurrent requests can multiply buffered copies. Firmware, model and full-chain heavy tasks use a non-blocking single-task gate and return 429 on contention, preventing a local thread pool and memory from being saturated by many large samples. The direct `/api/debug/eval` route uses the same assignment, increment, decrement, function-call and function-pointer side-effect checks as the assistant. MCP child processes inherit only the necessary launcher environment, each service has a concurrency cap and an 8 MiB JSON-RPC line limit, and ordinary RPC calls have a total timeout cap. The embedded model downloader has been removed. The bounded one-shot model CLI still rejects server-style, network and plugin runners.

Evidence graphs, the reverse core, the assistant and session manifests use one bounded text-coercion boundary. Objects with a custom `__str__` are not formatted at all. Only controlled scalars, standard paths and limited exception arguments are retained, preventing a hostile provider object from allocating a huge temporary string before truncation. Read-only extensions must register through `takeapart/extensions.py`. Their input stays below an explicit allowed root, reads and the evidence sink have separate budgets, and the contract exposes no arbitrary file handle, write path or dynamic import. Windows deployments can set `TAKEAPART_JOB_MEMORY_LIMIT_MB` to put Ghidra, GDB, model and MCP children in a Job Object with a process-group memory cap. Choose a value of at least 256 MiB for the sample sizes you analyze.

Uploads enforce a 16 GiB per-file limit and a 16.5 GiB shared staging budget. Short-lived locks during preflight, chunk accounting and final replacement, together with a `.part` file and atomic replacement, prevent concurrent uploads from exceeding the budget or leaving partial final files. Firmware tar/ZIP extraction prechecks central-directory entries, limits compression ratio, total time and output, rechecks resolved destinations and avoids symlink escapes. Multi-page Altium projects accept at most 64 documents, a 16 MiB manifest and 768 MiB of schematic files, and reject absolute references outside the project directory.

### Firmware decryption and plaintext

For a raw UBIFS image using the default fscrypt v2 policy (AES-256-XTS / CBC-CTS), run the [offline command above](#固件解密与明文留存) with your own paths. Supply a matching 64-byte binary master key file outside the project. The CLI takes its path. TakeApart does not copy the key file or save the key in settings. The HTTP API does not accept master keys. Plaintext is staged under the `fw/` subdirectory of TakeApart's application-data root and is removed on a normal application shutdown. The CLI removes firmware output when the command ends unless you explicitly pass `--keep`; a controlled server-side export may set `TAKEAPART_KEEP_FW_OUTPUTS=1`. Forced termination, power loss and filesystem snapshots can leave residual bytes, and SSD physical erasure is not guaranteed. Inspect plaintext, exported copies and sensitive logs before sharing the project.

### Retention and distribution

Windows protects API keys with DPAPI. Changing accounts or machines may require re-entry. Protect project paths, transcripts and reports separately. The latest 20 autosaved chats in the application-data `agent_sessions/` directory may contain tool output. Autosave and **导出对话** redact common keys, tokens, PEM blocks and long hexadecimal material, but still treat the files as sensitive. Use **清除历史记录** to clear them. Manage exported files under the application-data `reports/` directory, extracted firmware and copies separately.

Inspect packages for logs, settings and samples before sharing. Check the pinned versions and hashes in the [Ghidra download script](../scripts/fetch-ghidra.ps1) if verification fails. A firmware health result with `truncated=true` covers only part of the tree.

The optional REA fetch script pins a reviewed Git commit and verifies `HEAD` before installing dependencies. Changing `-Ref` is an upgrade decision and should be reviewed before running `npm`.
