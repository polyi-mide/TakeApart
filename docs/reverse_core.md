# TakeApart 逆向核心设计

## 目标

TakeApart 的逆向核心把函数、指令、基本块、调用边和跨层定位统一成可复核证据。每个结果都保留来源、地址、置信度和截断状态，方便从板图或设备树一路回到二进制中的具体位置。

## 实现边界

- `takeapart/reverse_core.py` 负责函数 dossier、稳定函数 ID、调用关系和 external/unknown 节点。
- `takeapart/cfg_core.py` 负责有界字节窗口的指令 IR、基本块、控制流边、直接调用、寄存器读写和 reaching-definition 数据流。
- `takeapart/evidence_graph.py` 负责把硬件、设备树、MMIO、函数、CFG 基本块和数据流事实合并成统一证据图。
- `/api/static/cfg` 和助手 `cfg` 暴露独立 CFG 结果。四层流水线只对已经观测到的 MMIO 函数提取有限窗口，避免全固件重复扫描。
- `/api/static/native-header` 只读取受限 ELF 固定头，可在启动 Ghidra 前确认架构、入口和运行时基址。它不映射段、不执行文件。
- `/api/static/native-analyze` 和助手 `native_scan` 走本项目自有的本地加载器。在 16 MiB 窗口内解析 ELF、PE 或指定架构的裸镜像，建立段、符号、字符串、直接调用目标和 `/dev`、`/sys` 硬件路径线索，再把函数窗口交给 `cfg_core`。硬件路径会标为 `string_literal/inferred`，不会伪装成动态行为。它不启动 Ghidra，不执行样本，也不把完整镜像复制到报告中。
- `/api/agent/skills` 和助手 `reverse_skill_plan` 提供自有的离线逆向工作流目录。它只生成工具组合与证据步骤，不加载外部 prompt/skill 包。
- 固件容器索引只读取 RKFW、RKAF 和 FIT 头部，将分区名、偏移、大小写入同一证据图。分区索引有 32 项上限，不会提取整张镜像。

## 算法来源与独立实现

审计 REA 时参考了它的证据账本、未知项保留和有界工作流设计。审计 IDA 时参考了公开可观察的逆向工作流概念，例如反汇编、交叉引用、控制流图和寄存器数据流。实现使用项目自己的 Python 数据结构和 Capstone 解码接口，没有复制 IDA、REA 或 Ghidra 的源代码、插件代码或私有实现。

## 证据规则

- 直接跳转和直接调用保留目标地址。
- 间接跳转、越界目标、不支持的架构和未解析寄存器使用保留为 unknown，并降低置信度。
- 调用图带有 `coverage.status`、`limited_directions`、`limitations` 和 `discovery`。provider 未声明覆盖范围时保持 `unknown`，不会把空列表解释为“没有调用”。
- reaching-definition 在 CFG 汇合处保留多条定义。内存别名、栈槽和标志寄存器不作未经证明的推断。
- 所有输入窗口、指令数、基本块、边、数据流事实和文本都有上限。达到上限时返回 `truncated`。

## 已知限制

当前本地加载器支持 ELF、PE 和裸镜像的有界初筛，指令解码支持 x86/x64、ARM/Thumb、ARM64 和 RISC-V。MIPS、PPC 以及完整 C 反编译仍由 Ghidra 路径负责。符号、字符串、直接调用和指针式字符串引用是可复核线索，间接调用、跳转表、内存别名和完整反编译仍然会保留 unknown 或 partial。自研数据流用于定位和审计辅助，不能替代人工复核或真实硬件验证。
