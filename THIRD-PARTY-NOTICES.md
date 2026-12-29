# 第三方组件与许可证说明

TakeApart 自身代码以 **MIT + Commons Clause 1.0** 许可证发布（见根目录 `LICENSE`）。
本文件列出随包分发的第三方组件、版权归属、许可证与源码获取方式；
许可证全文统一放在根目录 `LICENSES/`，组件自带的许可证文件仍保留在原目录。

本包**不包含** IDA Pro、Hex-Rays 反编译器或任何需要本机商业授权的组件。

## 随包组件总表

| 组件 | 版本 | 许可证 | 说明 |
| --- | --- | --- | --- |
| Python（嵌入式，`vendor\python`） | 3.12.10 | PSF License 2.0 | 宿主运行时，负责 Web 服务与各分析引擎 |
| Ghidra（`vendor\ghidra`） | 12.2 | Apache-2.0 | 静态分析内核（反汇编 + 反编译），首次运行由脚本下载 |
| Eclipse Temurin JDK（`vendor\jdk`） | 25.0.5.1+2 | GPLv2 + Classpath Exception | Ghidra 的 Java 运行时，首次运行由脚本下载 |
| PyGhidra / JPype1 / packaging | 3.2.0 / 1.8.1 / 26.4 | Apache-2.0 / Apache-2.0 / Apache-2.0 或 BSD-2 | Ghidra 的 Python 绑定 |
| GDB（`vendor\gdb`） | 17.2（MinGW-w64 / winlibs） | GPLv3+ | 动态调试后端，仅以独立子进程方式调用 |
| GDB 内嵌 Python 标准库（`vendor\lib\python3.9`） | 3.9.7 | PSF License 2.0 | GDB 链接 `libpython3.9.dll` 所需 |
| Node.js（`vendor\node`） | 24.22.1 | MIT | 前端 UI 测试与 MCP 子进程运行时 |
| llama.cpp（`vendor\llm`） | 最新 CPU 构建 | MIT | 本地小模型推理服务，首次使用由界面或脚本下载，下载后按 GitHub 发布页的 SHA-256 校验 |
| Qwen2.5-0.5B-Instruct GGUF（`vendor\llm\models`） | Q4_K_M | Apache-2.0 | 分析助手的本地小模型，首次使用下载，下载后按官方仓库记录的 SHA-256 校验 |
| binwalk 2.4.3 签名引擎（`takeapart\fwmagic`） | 2.4.3 | MIT | 固件特征扫描的内置魔数库 |
| olefile（`takeapart\_vendor\olefile`） | 0.47 | BSD-2-Clause | 离线解析 Altium/Office 复合文档 |
| Capstone（`vendor\python\...\capstone`） | 5.0.9 | BSD-3-Clause | 反汇编（固件/伪 C 视图） |
| pywebview / pythonnet / clr_loader | 6.2.1 / 3.2.1 / 0.3.1 | BSD-3-Clause / MIT / MIT | 原生窗口壳 |
| FastAPI / Starlette / Uvicorn | 0.165.2 / 1.10.0 / 0.55.0 | MIT / BSD-3-Clause / BSD-3-Clause | 本地 HTTP 服务 |
| OpenSSL（`vendor\python\libcrypto-3.dll`、`libssl-3.dll`） | 3.x | Apache-2.0 | Python `ssl` 模块的加密库 |
| SQLite（`vendor\python\sqlite3.dll`） | 3.x | Public Domain | Python `sqlite3` 模块 |
| libffi（`vendor\python\libffi-8.dll`） | 3.4.x | MIT | Python `ctypes` 模块的外部函数调用库 |
| Microsoft WebView2 SDK（`webview\lib`） | 1.0.3856.49 | BSD-3-Clause（Microsoft） | 窗口内嵌浏览器控件；许可证与声明全文见 `LICENSES\WebView2-NOTICE.txt`（系统运行时不在包内） |
| Microsoft VC++ 运行库 | 14.x | Microsoft 可再分发运行库条款 | `vcruntime140*.dll`、`msvcp140-*.dll` |

## Python 依赖清单（`vendor\python\Lib\site-packages`）

| 包 | 许可证 | 版权 / 作者 |
| --- | --- | --- |
| annotated_doc 0.0.7 | MIT | Sebastián Ramírez |
| annotated_types 0.8.0 | MIT | Adrian Garcia Badaracco, Samuel Colvin, Zac Hatfield-Dodds |
| anyio 4.16.0 | MIT | Alex Grönholm |
| bottle 0.13.5 | MIT | Marcel Hellkamp |
| capstone 5.0.9 | BSD-3-Clause | Nguyen Anh Quynh |
| cffi 2.1.1 | MIT-0 | Armin Rigo, Maciej Fijalkowski |
| click 8.5.1 | BSD-3-Clause | Pallets Projects |
| clr_loader 0.3.1 | MIT | Benedikt Reinartz |
| fastapi 0.165.2 | MIT | Sebastián Ramírez |
| h11 0.16.0 | MIT | Nathaniel J. Smith |
| idna 3.21 | BSD-3-Clause | Kim Davies |
| jpype1 1.8.1 | Apache-2.0 | Steve Menard, Karl Einar Nelson |
| opentelemetry_api 1.46.1 | Apache-2.0 | OpenTelemetry Authors |
| packaging 26.4 | Apache-2.0 或 BSD-2-Clause | Donald Stufft |
| proxy_tools 0.1.0 | MIT | Jonathan Tushman |
| pycparser 3.12 | BSD-3-Clause | Eli Bendersky |
| pydantic 2.14.4 | MIT | Samuel Colvin 等 Pydantic 贡献者 |
| pydantic_core 2.50.5 | MIT | Pydantic 贡献者 |
| pyghidra 3.2.0 | Apache-2.0 | DC3 / NSA Ghidra 团队 |
| pythonnet 3.2.1 | MIT | Python.NET 贡献者 |
| pypdf 7.2.0 | BSD-3-Clause | Mathieu Fenniak 及 pypdf 贡献者（PDF 引脚表文字提取） |
| pywebview 6.2.1 | BSD-3-Clause | Roman Sirokov |
| starlette 1.10.0 | BSD-3-Clause | Tom Christie |
| typing_extensions 4.16.0 | PSF-2.0 | Guido van Rossum 等 |
| typing_inspection 0.4.5 | MIT | Victorien Plot |
| uvicorn 0.55.0 | BSD-3-Clause | Tom Christie |

## GDB 17.2 与运行期 DLL（GPL 说明）

- `gdb.exe`、`gdbserver.exe` 为 GNU GDB 17.2 的 MinGW-w64 x86_64 构建（构建者 Brecht Sanders / winlibs）。
- GDB 使用 **GPLv3 或更新版本**；TakeApart 只以独立进程通过 GDB/MI 调用，未修改、未链接进自身代码。
- 许可证全文：`vendor\gdb\COPYING`；详细源码地址与 DLL 清单：`vendor\gdb\README-LICENSE.md`。
- 对应源码：<https://ftp.gnu.org/gnu/gdb/gdb-17.2.tar.xz>，winlibs 构建脚本/源码包：<https://winlibs.com/>。

同目录 DLL：

| DLL | 组件 | 许可证 |
| --- | --- | --- |
| `libexpat-1.dll` | Expat 2.8.1 | MIT |
| `libgcc_s_seh-1.dll`、`libstdc++-6.dll` | GCC 16.1 运行时 | GPLv3+ 与 GCC Runtime Library Exception 3.1 |
| `libgmp-10.dll` | GNU MP | LGPL-3.0+ |
| `libmpfr-6.dll` | GNU MPFR | LGPL-3.0+ |
| `libiconv-2.dll` | GNU libiconv 1.19 | LGPL-2.1+ |
| `libncursesw6.dll` | ncursesw | X11 风格许可证 |
| `libpython3.9.dll` | CPython 3.9.7 | PSF-2.0 |
| `libsource-highlight-4.dll` | GNU Source-highlight | GPLv3+ |
| `liblzma-5.dll` | XZ Utils liblzma 5.8.2 | Public Domain / 0BSD |
| `libz.dll` | zlib 1.3.2 | zlib |
| `libzstd.dll` | Zstandard | BSD-3-Clause |
| `xxhash.dll` | xxHash | BSD-2-Clause |
| `libwinpthread-1.dll` | MinGW-w64 winpthreads | MIT / ZPL-2.1 |
| `libmman.dll` | winlibs mmap 兼容层 | 随 winlibs 源码分发 |

上述 LGPL/GPL 组件的源码可从各自上游获取；`LICENSES/` 中附有 GPLv3、LGPLv3、LGPL-2.1 与 GCC Runtime Exception 全文。

## Ghidra 静态分析内核（`vendor\ghidra`、`vendor\jdk`）

- Ghidra 由美国国家安全局（NSA）开源发布，许可证为 **Apache License 2.0**，可自由再分发；本包默认不内置，首次使用时由 `scripts\fetch-ghidra.ps1` 从官方 GitHub Releases 下载。
- Ghidra 自带的第三方许可证清单在其 `licenses/` 目录（包含所有内置库的版权声明）。
- Ghidra 发行包内另有少量 LGPL / GPL 组件（Oxygen、Nuvola、Crystal Clear 图标与 GNU demangler 等），其许可证与对应源码分别随包放在 `vendor\ghidra\licenses\` 与 `vendor\ghidra\GPL\`；整包原样分发、不删改这些目录即可。
- JDK 使用 **Eclipse Temurin 25.0.5.1+2（GPLv2 + Classpath Exception）**，从官方 Adoptium 源下载；许可证与第三方声明在 `vendor\jdk\legal\`，NOTICE 在 `vendor\jdk\NOTICE`。
- JDK 对应源码：<https://github.com/adoptium>（Temurin 25.0.5.1+2 构建对应的 OpenJDK 源码），或 <https://openjdk.org/>。
- 三个组件都可离线准备：先在可联网机器上执行一次脚本，再整体复制 `vendor\ghidra`、`vendor\jdk` 与 `vendor\python` 到目标机；或构建时加 `build.ps1 -BundleGhidra` 直接打包。
- 缺少 Ghidra 时：静态分析与调试期反编译不可用，界面会提示执行 `scripts\fetch-ghidra.ps1`；其余工作区（固件、硬件、模型、助手基础分析）不受影响。

## 本地小模型（`vendor\llm`）

- llama.cpp：**MIT**，<https://github.com/ggml-org/llama.cpp>；许可证全文 `vendor\llm\LICENSE-llama.cpp`。
- Qwen2.5-0.5B-Instruct GGUF：阿里云通义千问团队发布，**Apache-2.0**；说明 `vendor\llm\models\NOTICE.md`，许可证全文 `vendor\llm\models\LICENSE-Qwen2.5.txt`。
- 首次使用时从 ModelScope / HuggingFace 下载（GitHub 下载运行时，失败自动镜像），之后完全离线。
- 二者默认不在分发包内；可离线准备后整体复制 `vendor\llm`，或构建时加 `build.ps1 -BundleLLM` 打包。
- 本地模型只在 `127.0.0.1` 上以子进程提供 OpenAI 兼容接口，不监听外部地址。

## 其他说明

- **示例程序**：`samples\keygenme.exe`、`samples\sleepy.exe` 均由项目内附带的 `keygenme.c`、`sleepy.c` 在本机构建，无第三方版权。
- **根文件系统解析器**：`takeapart\rootfs.py` 中的 SquashFS / cramfs / ext2-4 / FAT 解析均为按公开磁盘格式独立实现的只读代码，不包含 squashfs-tools（GPL-2.0）、mke2fs/e2fsprogs、mkfs.fat/dosfstools 或其他实现的代码；只读取用户提供的固件镜像，不修改原始文件。
- **测试用参考解码器（可选，不随包分发）**：`tests\fw_real_compare.py` 可以调用本机已安装的 7-Zip（LGPL）作为独立解码器，对比文件列表与大小；7-Zip 不在本项目内，也不随便携包分发，仅用于本地或自托管 runner 的验证。
- **界面资源**：图标为内联 SVG，字体使用系统字体，未嵌入第三方字体或图标库。
- **可选组件 REA**：不在本包内，默认从同级目录 `..\rea` 探测且不会自动启动；需要时执行 `scripts\fetch-rea.ps1`，脚本会固定并校验一个 Git 提交后再安装依赖。REA 自身以 **MIT** 许可证发布（<https://github.com/morluto/rea>，npm 包 `rea-agents`）；它驱动的逆向后端（Ghidra / IDA / Cutter / Hopper 等）由使用者自行遵守各自的许可证。
- **分析产物**：写入 `data\` 下（数据库、解包文件、报告、导出），可直接删除，不影响程序运行。
- **便携性**：包内配置（`data\config.json`、`data\mcp.json`）只使用相对路径；项目路径含中文时会在 `%LOCALAPPDATA%\TakeApart` 下创建 ASCII 目录联接，该目录仅本机存在，不属于分发包内容。
