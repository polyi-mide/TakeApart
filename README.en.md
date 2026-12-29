# TakeApart · Embedded Reverse Engineering Workbench

[![CI](https://img.shields.io/github/actions/workflow/status/polyi-mide/TakeApart/ci.yml?branch=main&label=CI)](https://github.com/polyi-mide/TakeApart/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/polyi-mide/TakeApart)](https://github.com/polyi-mide/TakeApart/releases) [![License: MIT + Commons Clause 1.0](https://img.shields.io/badge/license-MIT%20%2B%20Commons%20Clause%201.0-blue)](LICENSE)

[中文](README.md) · **English** · [Downloads / Releases](https://github.com/polyi-mide/TakeApart/releases) · [Quick start](#quick-start)

**Trace a signal from the schematic to the firmware, then test what you found on the board.**

TakeApart is a Windows desktop app with a Chinese interface. A device project keeps paths to your board files, firmware, extracted filesystem and analysis target alongside your notes. Reopen the project to pick up where you left off.

**Six workspaces**

- Hardware · Firmware · Models
- Static analysis · Debugging · Assistant

| Locate a signal on the PCB | Inspect registers and the stack in GDB |
| --- | --- |
| ![Highlighted PCB net and components](docs/ui_hw_pcb_net.png) | ![GDB paused at main](docs/ui_debug.png) |

## One board, three questions

### 1. Where are the debug pins?

Open Altium schematics and PCB layouts without installing Altium Designer. You can also open a KiCad project or import pin assignments from a PDF pin table. When opening a `.kicad_pro` file, TakeApart looks for a schematic or PCB with the same base name in the same directory.

Select a component on the schematic to locate it on the board. Follow a signal across a series resistor or ferrite bead to find potential SWD or UART test points.

### 2. What should I open in the firmware update?

Start with a Rockchip `update.img`. Extract the partitions, then scan `boot` again to find the kernel and device tree inside a FIT image. Check the device tree for the board model, serial console and partition layout. If the extracted `rootfs` contains RKNN, ONNX or TFLite models, open them in the model inspector to examine inputs, outputs and tensors.

In the hardware workspace, select **全链路分析** (Full-chain analysis) to trace connections across four layers — board designs, device trees and board support packages (BSPs), firmware and binaries, and on-device models. For example, check the board’s serial port against the device tree, then load a CMSIS-SVD peripheral map to bring register symbols and structures into Ghidra’s decompiler.

<details>
<summary>Firmware formats and screenshots</summary>

| Layer | Supported formats |
| --- | --- |
| Update packages and images | Rockchip RKFW / RKAF, U-Boot FIT, Android Sparse |
| Filesystems and flash | ext4, SquashFS (including Zstd), CramFS, JFFS2 log replay, UBI volume reconstruction, UBIFS extraction |
| Hardware description | Device trees (DTB / DTS / DTSI), CMSIS-SVD peripheral maps |

Offline extraction of raw UBIFS images encrypted with the default fscrypt v2 policy (AES-256-XTS / CBC-CTS) requires a matching 64-byte binary master key. Specify the key file through the local CLI only. TakeApart neither sends the key over HTTP nor saves it in settings. Plaintext remains in `data/fw/` after exit. See [CLI usage and plaintext retention](docs/security.md#firmware-decryption-and-plaintext).

| Firmware scan | Model inspector |
| --- | --- |
| ![Firmware scan results](docs/ui_firmware.png) | ![Model structure and tensors](docs/ui_model.png) |

</details>

### 3. Does execution reach this branch?

Follow strings and cross-references in Ghidra to find a function. Read the decompiled code alongside the control-flow graph, then set a breakpoint in GDB. Step through the code to see which registers change and where pointers lead. You can also analyze standalone Windows PE and Linux ELF files.

Static results can also produce a bounded function evidence graph. Each function receives a stable `evidence_id`, call edges retain their reference sites, and unresolved indirect targets remain explicit external/unknown nodes with truncation and fan-in/fan-out metadata. The assistant and full-chain report can therefore reuse the same reviewable reverse evidence instead of presenting a heuristic as a fact.

The `/api/static/cfg` route and the assistant `cfg` tool add a TakeApart-owned bounded instruction decoder. It emits instruction IR, basic blocks, control-flow edges, direct calls, register read/write summaries and reaching-definition data flow from the already-open byte window. The four-layer pipeline continues confirmed MMIO functions into CFG blocks and register-flow evidence. Unsupported architectures, out-of-window targets, indirect branches and unresolved register uses stay explicit as unknown or low-confidence evidence, and the decoder does not call IDA or Ghidra internals. See the [reverse core design](docs/reverse_core.en.md).

You can also run `native_scan` before starting Ghidra. It performs bounded local triage of ELF, PE or a caller-specified raw image, indexes segments, symbols, strings, direct call targets and `/dev` or `/sys` hardware-path leads, then sends function windows to the self-owned CFG decoder. Hardware paths are explicitly `string_literal/inferred` leads. Results distinguish complete, partial and unknown coverage.

For Rockchip update packages, the pipeline reads only RKFW/RKAF/FIT headers and records partition names, offsets and sizes as stable firmware evidence nodes. It does not copy the whole image to build this index.

For Cortex-M, open the **硬件探针 · SWD** (Hardware Probe) panel from the hardware workspace. When TakeApart recognizes a supported STM32 chip, it automatically suggests a target configuration, such as OpenOCD’s `target/stm32f4x.cfg` for STM32F4. Review the settings and connect via OpenOCD, pyOCD or J-Link GDB Server. You’ll need a compatible probe, drivers and the corresponding debug tools.

| Ghidra decompiler | Call graph |
| --- | --- |
| ![Decompiled function](docs/ui_decomp.png) | ![Function call graph](docs/ui_relations.png) |

## Assistant and offline use

- **Check the evidence.** Press `Ctrl+J` to open the assistant beside your work. Ask about a selected function, component or firmware image and compare the answer with the tool output.
- **Analyze locally.** Board parsing, firmware extraction and decompilation run on your machine without a cloud model.
- **Prepare an offline lab.** Python, GDB and other dependencies live in `vendor\`. Include Ghidra and the JDK when building a portable package.
- **Keep long sessions observable.** The status bar shows the main and child-process working set. The assistant has a total request deadline and cooperative stop, while the resource button clears idle caches without closing an active session.
- **Keep context reviewable.** Quick overview can use the current target, current workspace or project directory. It previews the file list and sizes first, and limits project discovery to a small set of sibling files instead of recursively scanning the disk.
- **Reuse reverse workflows.** The assistant includes `reverse_skill_plan`, which turns binary triage, CFG/value flow, call graphs, firmware, dynamic debugging and hardware bridges into bounded offline tool steps without loading external prompt packs.

<details>
<summary>See the assistant’s quick overview</summary>

![Quick overview and tools in the assistant workspace](docs/ui_agent.png)

</details>

## Quick start

**Requirements** · Windows 10/11 x64 and Microsoft Edge WebView2 Runtime. First launch downloads about 1–2 GB of dependencies. Once installed, board analysis, firmware extraction, decompilation and local debugging work offline.

1. Download `TakeApart-<version>-source-windows-x64.zip` from [Releases](https://github.com/polyi-mide/TakeApart/releases). Extract the entire source and launcher package, then double-click `TakeApart.exe`. From a Git checkout, double-click [start.bat](start.bat).
2. Open a single file in its workspace, or select **工程** (Project) in the toolbar to associate board files and firmware with the same device.
3. Open the assistant and use `recon` or `reverse_skill_plan` to establish a local evidence baseline before going deeper in each workspace.

This guide covers the current source tree. Published releases may differ. See [startup troubleshooting](docs/troubleshooting.md#english) or [file an issue](https://github.com/polyi-mide/TakeApart/issues) with sensitive details removed.

<details>
<summary>Build a portable package from source</summary>

Run [init.bat](init.bat) to prepare dependencies, then run this command from the project root.

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Zip -BundleGhidra
```

The command above creates `dist\TakeApart-portable-<version>.zip`. Omit `-BundleGhidra` for a smaller package that requires downloading Ghidra and the JDK before static analysis. See the [build script](build.ps1) and [package verifier](scripts/verify-portable.ps1).

</details>

> **Safety** · Only analyze authorized targets. Debugging executes target code. Connecting a probe may halt or reset a device. Isolate untrusted samples and review what you can share before using a remote model. See the [threat model and security boundaries](docs/security.md#english).

**Documentation** · [Startup troubleshooting](docs/troubleshooting.md#english) · [Security boundaries](docs/security.md#english) · [Roadmap](docs/roadmap.en.md) · [CI status](https://github.com/polyi-mide/TakeApart/actions/workflows/ci.yml)

## License and credits

TakeApart uses [MIT with Commons Clause 1.0](LICENSE), which restricts sale. Review the [third-party notices](THIRD-PARTY-NOTICES.md) and [license texts](LICENSES/) before redistribution.

Headless browser tests capture the screenshots for the [main interface](tests/webui_test.mjs), [hardware](tests/webui_hw_test.mjs) and [models](tests/webui_model_test.mjs). Hardware screenshots use a test project from [altium2kicad](https://github.com/thesourcerer8/altium2kicad) (GPL-2.0). The project is excluded from the package.
