# TakeApart · 嵌入式逆向工作台

[![CI](https://img.shields.io/github/actions/workflow/status/polyi-mide/TakeApart/ci.yml?branch=main&label=CI)](https://github.com/polyi-mide/TakeApart/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/polyi-mide/TakeApart)](https://github.com/polyi-mide/TakeApart/releases) [![License: MIT + Commons Clause 1.0](https://img.shields.io/badge/license-MIT%20%2B%20Commons%20Clause%201.0-blue)](LICENSE)

**中文** · [English](README.en.md) · [下载 / Releases](https://github.com/polyi-mide/TakeApart/releases) · [快速开始](#快速开始)

**从原理图上的一根信号线，追到固件里的一段代码，再到真机上验证。**

TakeApart 是一款中文 Windows 桌面工具。用一个设备工程管理板图、固件、解包目录、分析目标和笔记。下次打开工程，就能沿着上次记录的路径继续分析。

**六个工作区**

- 硬件分析 · 固件分析 · 模型分析
- 静态分析 · 动态调试 · 分析助手

| 在 PCB 上定位信号 | 在 GDB 中观察寄存器和栈 |
| --- | --- |
| ![PCB 网络高亮与器件定位](docs/ui_hw_pcb_net.png) | ![动态调试停在 main，显示寄存器和栈](docs/ui_debug.png) |

## 用一块板子看懂 TakeApart

### 1. 调试接口藏在哪？

直接打开 Altium 原理图和 PCB，无需安装 Altium Designer。也可以打开 KiCad 工程（`.kicad_pro` 会查找同目录下的同名原理图或 PCB），或从 PDF 引脚表导入引脚信息。

选中原理图上的器件，跳到 PCB 查看它在板上的位置。遇到串联电阻或磁珠，还能往后追一跳，查找可能引出 SWD、UART 信号的测试点。

### 2. 升级包里，哪个文件值得看？

以 Rockchip `update.img` 为例，先拆出分区，再对 `boot` 继续扫描，展开 FIT 中的内核和设备树。设备树能告诉你板型、串口和分区布局。展开 `rootfs` 后，还可以把发现的 RKNN、ONNX 或 TFLite 模型直接送到模型窗口，查看输入输出和张量。

在硬件页运行 **全链路分析**，可联合分析板图、设备树/BSP、固件与二进制、端侧模型四层信息。例如，先用设备树核对板上的串口，再加载 CMSIS-SVD 外设映射，把寄存器符号和结构体带入 Ghidra 反编译视图。

<details>
<summary>查看固件格式和界面截图</summary>

| 层级 | 支持的格式 |
| --- | --- |
| 升级包与镜像 | Rockchip RKFW / RKAF、U-Boot FIT、Android Sparse |
| 文件系统与闪存 | ext4、SquashFS（含 Zstd）、CramFS、JFFS2 日志回放、UBI 卷重建、UBIFS 提取 |
| 硬件描述 | 设备树（DTB / DTS / DTSI）、CMSIS-SVD 外设映射 |

支持 fscrypt v2 默认策略加密的裸 UBIFS 镜像离线提取（AES-256-XTS / CBC-CTS），需提供匹配的 64 字节二进制主密钥。密钥仅通过本地命令行指定文件，不经 HTTP 接口传输，不保存到配置中。退出后明文仍保留在 `data/fw/`，详见[命令行用法与明文留存说明](docs/security.md#固件解密与明文留存)。

| 固件扫描 | 模型检视 |
| --- | --- |
| ![固件扫描结果](docs/ui_firmware.png) | ![模型结构与张量](docs/ui_model.png) |

</details>

### 3. 代码真的走到了这里吗？

用 Ghidra 从字符串和交叉引用定位函数，结合反编译结果和控制流图读懂分支。切到 GDB，设断点、单步执行，直接查看哪些寄存器变了、指针指向哪里。也可以单独分析 Windows PE 和 Linux ELF。

静态分析结果可以进一步生成有界的函数证据图。每个函数得到稳定 `evidence_id`，调用边保留来源地址，无法解析的间接目标保留为 external/unknown 节点，并返回截断状态和入出度。这样助手和全链路报告可以复用同一份可复核的逆向证据，而不会把启发式推断当成确定事实。

在此基础上，`/api/static/cfg` 和助手的 `cfg` 工具使用本项目自研的有界指令解码器生成 IR、基本块、控制流边、直接调用、寄存器读写摘要和 reaching-definition 数据流。四层流水线会把已确认的 MMIO 函数继续连接到 CFG 基本块和寄存器数据流证据。解码器只接收已经打开的字节窗口，不调用 IDA 或 Ghidra 的内部实现，对不支持的架构、越界目标、间接跳转和未解析寄存器使用明确标注未知或低置信度。详见[逆向核心设计](docs/reverse_core.md)。

无需启动 Ghidra 也可以用 `native_scan` 对当前目标做本地初筛。它在有界窗口内解析 ELF、PE 或指定架构的裸镜像，索引段、符号、字符串、直接调用目标和 `/dev`、`/sys` 硬件路径线索，再把函数窗口交给自研 CFG。硬件路径只作为 `string_literal/inferred` 线索，结果明确区分 complete、partial 和 unknown。

对 Rockchip 升级包，流水线会只读索引 RKFW/RKAF/FIT 分区的名称、偏移和大小，把分区作为固件证据图中的稳定节点。它不会为了建立索引而复制整张镜像。

调试 Cortex-M 时，可从硬件页打开 **硬件探针 · SWD** 面板。识别到支持的 STM32 型号后，面板会自动推荐探针目标配置，例如为 STM32F4 推荐 OpenOCD 的 `target/stm32f4x.cfg`。确认配置后，通过 OpenOCD、pyOCD 或 J-Link GDB Server 连接目标板。真机调试需要兼容的探针、驱动和对应的调试工具。

| Ghidra 反编译 | 函数调用关系 |
| --- | --- |
| ![反编译视图](docs/ui_decomp.png) | ![函数调用关系图](docs/ui_relations.png) |

## 助手与离线部署

- **随时核对证据**。按 `Ctrl+J` 在当前视图旁打开分析助手，围绕选中的函数、器件或固件提问，对照工具返回的证据核查结论。
- **本地分析**。板图解析、固件提取和反编译可在本机完成，无需配置云端模型。
- **按需分发**。Python、GDB 等运行环境放在项目的 `vendor\` 目录。可把 Ghidra 和 JDK 一起打进便携包，方便在离线实验室部署。
- **可控地长期运行**。状态栏显示主进程与子进程工作集，助手支持单次请求总超时和停止，点击资源胶囊只清理空闲缓存，不会关闭当前分析会话。
- **上下文可核对**。快速剖析可选择当前目标、当前工作区或项目目录，先预览文件清单与大小，再生成报告；项目目录只读取有限同级文件，不递归扫描整块磁盘。
- **逆向工作流可复用**。助手内置 `reverse_skill_plan`，会把二进制初筛、CFG/值流、调用图、固件、动态调试和软硬桥接整理成离线工具步骤，不加载外部提示词包。

<details>
<summary>查看分析助手的「快速剖析」界面</summary>

![分析助手工作区中的快速剖析结果与工具列表](docs/ui_agent.png)

</details>

## 快速开始

**运行环境**　Windows 10/11 x64，需安装 Microsoft Edge WebView2 Runtime。首次启动会联网下载约 1–2 GB 的运行环境。依赖就绪后，板图解析、固件解包、反编译和本地调试都可离线使用。

1. 从 [Releases](https://github.com/polyi-mide/TakeApart/releases) 下载源码与启动器压缩包 `TakeApart-<版本>-source-windows-x64.zip`，完整解压后双击 `TakeApart.exe`。从 Git 仓库启动可直接双击 [start.bat](start.bat)。
2. 只有一个文件时，直接在对应工作区打开。有板图和固件时，点顶栏 **工程**，把它们关联到同一台设备。
3. 打开分析助手后，先用 `recon` 或 `reverse_skill_plan` 建立本地证据基线，再按工作区逐步深入。

本文介绍当前源码，已发布版本的功能可能有所不同。遇到问题可先看[启动排错](docs/troubleshooting.md)，也可[提交 Issue](https://github.com/polyi-mide/TakeApart/issues)。请隐去敏感信息。

<details>
<summary>从源码构建便携包</summary>

先运行 [init.bat](init.bat) 准备依赖，再在项目根目录执行以下命令。

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Zip -BundleGhidra
```

上述命令默认生成 `dist\TakeApart-portable-<版本>.zip`。去掉 `-BundleGhidra` 可减小包体积，使用静态分析前需另行下载 Ghidra 和 JDK。更多选项见 [构建脚本](build.ps1) 和 [便携包校验脚本](scripts/verify-portable.ps1)。

</details>

> **安全提示**　仅分析有权测试的目标。动态调试会执行目标代码，连接探针可能暂停或复位设备。请在隔离环境中处理不可信样本。启用远程模型前，请确认所选上下文允许外发。详见[威胁模型与安全边界](docs/security.md)。

**文档** · [启动排错](docs/troubleshooting.md) · [威胁模型与安全边界](docs/security.md) · [完善路线](docs/roadmap.md) · [CI 状态](https://github.com/polyi-mide/TakeApart/actions/workflows/ci.yml)

## 许可与致谢

TakeApart 采用 [MIT + Commons Clause 1.0](LICENSE)，包含销售限制。分发前请查阅[第三方组件声明](THIRD-PARTY-NOTICES.md)和[许可证全文](LICENSES/)。

截图由无头浏览器测试自动生成，涵盖[主界面](tests/webui_test.mjs)、[硬件分析](tests/webui_hw_test.mjs)和[模型分析](tests/webui_model_test.mjs)。硬件截图使用 [altium2kicad](https://github.com/thesourcerer8/altium2kicad) 的测试工程（GPL-2.0），该工程不随包分发。
