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

Offline extraction of raw UBIFS images encrypted with the default fscrypt v2 policy (AES-256-XTS / CBC-CTS) requires a matching 64-byte binary master key. Specify the key file through the local CLI only. TakeApart neither sends the key over HTTP nor saves it in settings. A normal application shutdown removes the `fw/` output under the application-data root, and the CLI removes firmware output when it exits. Use `--keep` or set `TAKEAPART_KEEP_FW_OUTPUTS=1` only when an explicit export is required. Forced termination, power loss and filesystem snapshots may still leave residual bytes. See [CLI usage and plaintext retention](docs/security.md#firmware-decryption-and-plaintext).

```powershell
.\vendor\python\python.exe -m takeapart.ubifs_keys "D:\work\root.ubifs" --key-file "D:\keys\master.bin"
```

| Firmware scan | Model inspector |
| --- | --- |
| ![Firmware scan results](docs/ui_firmware.png) | ![Model structure and tensors](docs/ui_model.png) |

</details>

### 3. Does execution reach this branch?

Follow strings and cross-references in Ghidra to find a function. Read the decompiled code alongside the control-flow graph, then set a breakpoint in GDB to inspect register and pointer changes. Standalone Windows PE and Linux ELF files are supported as well.

TakeApart’s bounded reverse core turns static results into function evidence graphs with `evidence_id`, CFGs, register summaries and reaching-definition data flow. `native_scan` provides local triage for ELF, PE and raw images without starting Ghidra. Rockchip partitions are indexed read-only, and confirmed MMIO functions can continue into the software-hardware evidence chain. Indirect branches, unsupported architectures and inferred hardware paths remain explicit as unknown or low-confidence evidence. See the [reverse core design](docs/reverse_core.en.md). The **硬件探针 · SWD** (Hardware Probe) panel suggests OpenOCD, pyOCD or J-Link settings for recognized Cortex-M chips.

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
- **Keep assistant backends explicit.** The embedded 0.5B assistant and downloader are retired. Assistant conversations use a user-configured OpenAI-compatible endpoint, a controlled CLI or the test mock backend. Model-file auditing and the separate bounded one-shot `llama.cpp` CLI runner remain available.
- **Protect outbound context by default.** Remote models receive evidence summaries, addresses/offsets and confidence by default. Full strings and decompiler text require a second confirmation in assistant settings. Ollama and LM Studio are user-configured local OpenAI-compatible endpoints. TakeApart does not download or start an embedded model for them.

<details>
<summary>See the assistant’s quick overview</summary>

![Quick overview and tools in the assistant workspace](docs/ui_agent.png)

</details>

## Quick start

**Requirements** · Windows 10/11 x64 and Microsoft Edge WebView2 Runtime. First launch downloads about 1–2 GB of dependencies. Once installed, board analysis, firmware extraction, decompilation and local debugging work offline. A source checkout stores runtime data in `%LOCALAPPDATA%\TakeApart\data` by default, while portable bundles keep using their bundled `data\` directory. Set `TAKEAPART_DATA_DIR` to an absolute path when a managed location is required.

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
