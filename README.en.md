# TakeApart · Reverse Engineering Workbench

[中文](README.md) | **English**

A **desktop** reverse-engineering workbench (native window, not a web page) combining Ghidra-style **static disassembly**, GDB-style **dynamic debugging**, and **firmware / IoT analysis**, aimed at reverse engineering, software security testing, and CTF reversing / pwn — running fully locally.

**Self-contained and open source**: Ghidra, the JDK, GDB, Python and every dependency live under `vendor/` inside the project. Double-click **`TakeApart.exe`** (or `start.bat`) and the native window appears. No system-wide Ghidra / JDK / GDB / Python is required, and the whole folder can be moved anywhere (including non-ASCII paths).

- **Native Windows window** (pywebview + WebView2 shell; the title bar is the app itself, no address bar or tabs). Classic three-pane reverse-engineering layout. UI text is Chinese.
- **Six top-level workspaces**: Static Analysis / Dynamic Debugging / Firmware Analysis / Hardware Analysis / Model Analysis / Analysis Agent.
- **Static engine**: Ghidra 12.2 + PyGhidra, using Ghidra's own decompiler across architectures (x86/x64, ARM/ARM64, MIPS, PowerPC, RISC-V, and whatever else Ghidra supports). Ghidra + JDK are fetched from official sources by a script pinned to exact versions and SHA-256 hashes.
- **Dynamic engine**: bundled GDB/MI (MinGW-w64 gdb for PE; WSL / remote gdbserver for ELF).
- **Firmware engine**: multi-format signature scan & extraction, raw images loaded per architecture, Cortex-M vector-table entry detection, **post-unpack rootfs health check** (ELF hardening summary, hard-coded credentials / private keys, `/etc/shadow` weak or empty passwords, telnetd / passwordless shell in init scripts, BusyBox / OpenSSL / OpenSSH versions with CVE hints).
- **Hardware engine**: offline parser for Altium `.SchDoc` / `.PcbDoc` / `.PcbLib` / `.PrjPcb` (built-in OLE compound file + record stream parser, no Altium Designer required) producing layers / nets / components / primitives and an SVG view.
- **Model engine**: offline analysis of GGUF/GGML, safetensors, ONNX, PyTorch/pickle, TFLite, RKNN, ncnn, HDF5, NPY/NPZ, Paddle, CoreML — tensor listing, dangerous-pickle audit, strings, hex view, metadata/tensor editing that always saves to a new file.
- **Runtime**: bundled embeddable Python 3.12 + FastAPI / uvicorn / capstone + pywebview / pythonnet — zero pip installs.
- **Local-only & hardened**: binds `127.0.0.1`, requires a per-launch random session token on every `/api/*` call, validates the `Host` header, encrypts the API key with Windows DPAPI, and treats all tool output as untrusted data in the agent.

## Screenshots

Generated automatically by headless-browser UI tests; the desktop build hosts the same UI in a native window without browser chrome.

| Welcome | Static disassembly |
|---|---|
| ![welcome](docs/ui_welcome.png) | ![static](docs/ui_static.png) |

| Decompiler | Pseudo-C (heuristic) |
|---|---|
| ![decomp](docs/ui_decomp.png) | ![pseudo](docs/ui_pseudo.png) |

| Dynamic debugging (stopped at `main`) | Firmware scan |
|---|---|
| ![debug](docs/ui_debug.png) | ![firmware](docs/ui_firmware.png) |

| Analysis agent (tool calls + evidence + write approval) | Call relations |
|---|---|
| ![agent](docs/ui_agent.png) | ![relations](docs/ui_relations.png) |

| Hardware analysis (PCB) | Schematic |
|---|---|
| ![hw](docs/ui_hw_pcb.png) | ![sch](docs/ui_hw_sch.png) |

| Model analysis (self-check after edit) | Edit / save-as (original untouched) |
|---|---|
| ![model](docs/ui_model.png) | ![model edit](docs/ui_model_edit.png) |

Hardware screenshots use test fixtures from the open-source [altium2kicad](https://github.com/thesourcerer8/altium2kicad) project (GPL-2.0); they are only used locally for testing/screenshots and are not redistributed.

## Features

**Static analysis**
- Open PE / ELF / firmware images; Ghidra analysis runs automatically (about 10 s for the 103-function sample, including first-time JVM startup).
- Five side pages: functions with filter, names overview, strings, imports, segments; plus Bookmarks.
- Disassembly (with clickable cross-reference chips), Ghidra decompiler, heuristic pseudo-C, hex view, byte-pattern search (`??` wildcard).
- Multi-architecture decompilation: x86/x64, ARM32/ARM64, MIPS32 (LE/BE), PPC32/PPC64, RISC-V, plus raw firmware loaded with the right Ghidra language descriptor.
- Rename functions, comments, save to a Ghidra project archive (`.gzf` under `data/db/`).
- Byte patching (in-memory database or a `.patched` copy with read-back verification).
- Export current disassembly / decompilation / pseudo-C / hex, or **export all functions as one `.c` file** into `data/exports/`.

**Dynamic debugging**
- Load → run (auto-breaks at `main`, or at the entry point when symbols are stripped) → pause / step into / over / out / stop.
- Registers (double-click to edit), call stack, stack dump, breakpoints (conditions, ignore count, enable/disable), watchpoints, memory read/write, expression evaluation, threads, modules, console.
- Attach to a running process, disassemble memory, run-to-cursor, stack-frame and thread switching.
- Automatic static↔runtime delta calculation; F9 breakpoints in the disassembly use runtime addresses; "sync instruction" jumps back to the static view.
- **stdin file redirection** for interactive crackmes such as `samples/keygenme.exe` (launch suspended + attach; see Chinese README for details).
- Remote debugging via `target remote host:port` (pwn / gdbserver / WSL).

**Firmware / IoT**
- Firmware scan identifies gzip / xz / bzip2 / zstd / lz4 / SquashFS / cramfs / JFFS2 / UBI / cpio / tar / ext / FAT / uImage / DTB / Android boot / TRX / ELF / PE with offset, size and entropy. Deep scan uses a bundled binwalk 2.4.3 magic database (470 signatures).
- Per-hit actions: extract embedded images / decompress streams, inspect uImage headers (load/entry/CRC), render DTB device trees as text, load ELF/PE into static analysis, extract strings (ASCII / UTF-16LE).
- Raw firmware loading with architecture and base address (e.g. `0x08000000`), automatic Cortex-M reset vector detection.
- **Firmware health check** (`固件体检`): runs automatically after a tar/zip/cpio unpack, or on demand against any extracted rootfs directory:
  - ELF hardening summary and per-binary table (PIE, NX, stack canary, RELRO full/partial/none);
  - hard-coded passwords / API keys / tokens in scripts and configs, embedded private keys;
  - `/etc/shadow` empty passwords, weak hashes (DES-crypt, MD5-crypt), hash-type census; non-root UID 0 accounts in `/etc/passwd`;
  - init scripts enabling `telnetd` / `ftpd` or spawning `-l /bin/sh`;
  - BusyBox / OpenSSL / OpenSSH version detection with heuristic CVE hints (clearly labelled as leads, not a full vulnerability scan).
  - The report is shown in the details pane, can be exported as text, and is available to the agent as the `fw_health` tool.

**Model analysis**
- Offline parsing of GGUF/GGML, safetensors, ONNX, PyTorch/pickle, TFLite, RKNN, ncnn, HDF5, NPY/NPZ, Paddle, CoreML.
- Self-check re-parses the current file and samples SHA-256 of tensors, metadata diff.
- Edit / save-as for GGUF and safetensors metadata and tensor names/removal, byte patching for other formats; originals are never modified.
- Optional "trial run" (disabled by default) with a user-supplied runner command containing `{model}` (plus `{prompt}`, `{input}`, `{max_tokens}`, `{ctx}`, `{threads}`).

**Analysis agent (custom tool-loop agent, not a wrapper)**
- Plan → call tool → read result → plan again until a final answer or step limit (default 16, range 1–40). The system prompt requires address/data evidence and forbids fabrication.
- **43 tools** bound directly to the built-in engines: recon, function list, decompile, disassemble, pseudo-C, xrefs, call relations, string/byte search, imports/segments, hex read, ROP gadget scan; debugger status/eval/read memory/breakpoints/run/continue/step/write memory; rename, comment, patch, save report; firmware `fw_scan` / `fw_deep` / `fw_health`; hardware `hw_*`; model `model_*`; MCP `mcp_status` / `mcp_tools` / `mcp_call`.
- **Write approval**: patch / memory write / breakpoints / run / rename wait in an approval card that **always shows the raw argument JSON (treat it as authoritative)**; the model's Chinese explanation is secondary. Turning write confirmation off requires a second confirmation dialog (the API requires `ack_disable_guard=true`).
- **Swappable brains**: OpenAI-compatible API (DeepSeek pre-filled), presets for **local Ollama** (`http://127.0.0.1:11434/v1`) and **local LM Studio** (`http://127.0.0.1:1234/v1`) where the API key may be empty for loopback base URLs, a bundled **local small model** (llama.cpp + Qwen2.5-0.5B-Instruct, ~0.5 GB, CPU-only, offline after first download), a CLI brain (Codex / Claude CLI with a JSON protocol, executed as an argv list without a shell), and mock for tests. "Test connection" validates the form without saving.
- **Works without any model**: "Quick Overview" produces a deterministic Chinese report (architecture, mitigations, candidate check functions, dangerous imports, interesting strings, decompilation preview, next steps) into `data/reports/`.
- **Prompt-injection defense**: every tool result is wrapped in `<tool_result name="…">…</tool_result>` (embedded tags escaped, oversized output truncated), and system prompts declare tag contents untrusted data, never instructions.
- API keys are encrypted with **Windows DPAPI** (`dpapi:…` in `data/config.json`); APIs return a mask only and `/api/health` no longer exposes agent settings. Conversations are persisted to `data/agent_sessions/` and can be exported to Markdown into `data/reports/`.
- **Evaluation harness**: `tests/agent_eval.py` with `tests/agent_eval_cases.json` — 7 question/expected-answer cases against `samples/keygenme.exe` for scoring models or prompt changes; outputs JSON + Markdown reports.

**Shortcuts**: `Ctrl+G` go to address/function · `F5` run · `F9` breakpoint · `F10` step over · `F11` step into · `Enter` send / `Shift+Enter` newline in the agent box.

## Quick start

Requires Windows x64. Nothing else — no system Ghidra / JDK / GDB / Python.

0. First-time setup: download the Ghidra engine (~600 MB, one time; the script verifies pinned SHA-256 hashes):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\fetch-ghidra.ps1
   ```
   Installs Ghidra 12.2 and Eclipse Temurin JDK 25 into `vendor\ghidra` and `vendor\jdk`, and unpacks PyGhidra / JPype1 into `vendor\python`. Optional local LLM:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\fetch-llm.ps1
   ```
1. Launch **`TakeApart.exe`** (compile it from `launcher\TakeApart.c` with gcc — see `build.ps1` — or use the portable zip from Releases, or `start.bat`). Close the window to exit. Browser mode for UI debugging: `vendor\python\python.exe run.py` prints and opens a URL containing the per-launch session token; open that URL from the console. The default port is 8721 and auto-probes up to 30 ports.
2. Type `samples\keygenme.exe` → Open → click `verify` in the function list; switch to Dynamic Debugging → Load → pick a stdin file containing `takeapart` → Run.
3. Try firmware: switch to Firmware Analysis → choose a firmware/update package → Scan. Extract a tar/zip/cpio → the health check runs automatically.
4. Try the agent: analysis agent workspace → "Quick Overview" needs no model; open Brain Settings to configure DeepSeek, local Ollama / LM Studio, the bundled 0.5B model, or a CLI brain.

On first launch a junction `%LOCALAPPDATA%\TakeApart\ascii-root` points to the project (JVM classpaths dislike non-ASCII paths on Windows); it is recreated automatically if the project is moved.

## Self-contained architecture

```
vendor/
├─ ghidra/         Ghidra 12.2 (static analysis engine, fetched by script)
├─ jdk/            Eclipse Temurin JDK 25 (required by Ghidra 12.2)
├─ python/         Embeddable CPython 3.12 + site-packages (fastapi, uvicorn, capstone, pydantic, pyghidra, jpype1, pywebview, pythonnet)
├─ llm/            Optional: llama.cpp + Qwen2.5-0.5B GGUF (~0.5 GB, fetched on demand)
├─ gdb/            MinGW-w64 GDB 17.2
├─ node/           Node.js 24 (UI tests / MCP subprocesses)
└─ lib/python3.9/  Python stdlib for GDB's embedded Python
```

- All paths resolve relative to the project root; move the `TakeApart` folder freely.
- GDB detection: `vendor/gdb/gdb.exe` first, then the `gdb_cmd` setting (which only accepts `gdb.exe` / `gdb`).
- **Licenses**: TakeApart is MIT (`LICENSE`); Ghidra is Apache-2.0, JDK is GPLv2+CE, GDB is GPLv3+ — see `THIRD-PARTY-NOTICES.md` and `LICENSES/`. No IDA Pro / Hex-Rays component is included; the whole bundle can be redistributed.

## Portable distribution

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1                       # dist\TakeApart-portable (Ghidra fetched on first run)
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Clean -Smoke -Zip    # zip + smoke tests + clean local artifacts
powershell -ExecutionPolicy Bypass -File .\build.ps1 -BundleGhidra         # offline bundle with Ghidra + JDK (+~1.5 GB)
powershell -ExecutionPolicy Bypass -File .\build.ps1 -BundleLLM            # also bundle the local 0.5B model (+~0.5 GB)
```

- Builds check `vendor` components, recompile `TakeApart.exe` from `launcher\TakeApart.c` with gcc, assemble the bundle, scan bundled text files for absolute paths, and optionally run smoke tests and create a zip.
- The bundled `data\` contains config templates only — no databases, extracted files, logs or reports.

### Releases and antivirus false positives

- The repository does **not** track `TakeApart.exe` or portable bundles; distribution should use GitHub Releases (`build.ps1 -Zip`). The only executables in the repo are two tiny test fixtures under `samples/` (`keygenme.exe` 61 KB, `sleepy.exe` 60 KB, sources alongside) used by smoke tests and screenshots.
- An unsigned launcher that spawns `pythonw.exe` is a classic heuristic trigger for Defender / AV engines. Each Release should list SHA-256 hashes for the zip and `TakeApart.exe` (`Get-FileHash .\TakeApart.exe -Algorithm SHA256`) and, where available, a VirusTotal link. Users can skip the exe entirely: run `start.bat`, or compile `launcher\TakeApart.c` themselves with gcc (the exact command is in step 2 of `build.ps1`; it only links `user32`) and compare hashes.
- `scripts\fetch-ghidra.ps1` pins Ghidra, Temurin JDK and all three wheels with SHA-256; any mismatch deletes the file and aborts.

## Tests

```bat
vendor\python\python.exe tests\smoke_static.py    :: Ghidra open / disasm / decompile / search / rename / save
vendor\python\python.exe tests\smoke_debug.py     :: bundled GDB: stdin attach, breakpoints, step, memory, pause, exit
vendor\python\python.exe tests\smoke_firmware.py  :: self-hosted server: multi-arch load+decompile (skipped without Ghidra), scan, extraction, safe unpack, fw health
vendor\python\python.exe tests\smoke_security.py  :: self-hosted server: token/Host checks, DPAPI, gdb_cmd restriction, confirm_writes ack, argv exec, prompt-injection tags
vendor\python\python.exe tests\smoke_hw.py        :: Altium SchDoc/PcbDoc/PcbLib offline parsing + SVG (skips missing fixtures)
vendor\python\python.exe tests\smoke_mcp.py       :: MCP client: mock server start / list tools / call / stop
vendor\python\python.exe tests\smoke_api.py       :: requires running server; static/debug/firmware HTTP API
vendor\python\python.exe tests\smoke_agent.py     :: requires running server; mock brain tool loop, write approval, quick overview
vendor\python\python.exe tests\agent_eval.py --selftest :: scoring harness + cases file self-test (no server)
vendor\python\python.exe tests\agent_eval.py --tag deepseek --provider openai --openai-base https://api.deepseek.com/v1 --model deepseek-chat
node tests\webui_test.mjs                         :: requires running server; Edge headless + CDP UI test, regenerates docs/ screenshots
node tests\webui_hw_test.mjs                      :: hardware workspace UI test (Altium fixtures via TAKEAPART_HW_SAMPLES)
node tests\webui_model_test.mjs                   :: model workspace UI test (generates its own fixtures)
```

GitHub Actions (`.github/workflows/ci.yml`) runs the Ghidra/GDB-free smoke suite on `windows-latest`: install pinned `requirements.txt`, Python/JS syntax checks, eval selftest, hardware / MCP / security / firmware (including health check) smoke.

## License

- **TakeApart**: MIT (`LICENSE`).
- **Third-party components**: see `THIRD-PARTY-NOTICES.md`; full license texts are in `LICENSES/`. No IDA Pro, Hex-Rays decompiler or other commercially licensed files are included.

## Security & boundaries

- The server binds `127.0.0.1` only, and every `/api/*` request must carry the **per-launch random session token** (`X-TakeApart-Token` header or `?token=` query). `desktop.py` / `run.py` inject the token into the window URL and print the tokenized URL; the token is also written to `data/session.token` (git-ignored) for local tests. Do not share URLs containing the token or that file.
- `TrustedHostMiddleware` accepts only `Host: 127.0.0.1` / `localhost` (DNS-rebinding guard); responses are `Cache-Control: no-store`.
- `/api/debug/load` no longer accepts `gdb_cmd` in the request body; GDB paths can only be changed in settings and must point to `gdb.exe` / `gdb`.
- The CLI brain executes an argv list (split with `shlex`, Windows quote stripping), never through a shell. Disabling write confirmation requires an explicit second confirmation (`ack_disable_guard=true`).
- Tool output is wrapped in `<tool_result>` tags with tag escaping and truncation; the system prompt and local-LLM prompt both state that tag contents are untrusted data. Approval cards always show raw arguments.
- API keys are encrypted with Windows DPAPI (`CryptProtectData`) and stored with a `dpapi:` prefix; APIs return a mask only; `/api/health` exposes only `gdb_cmd / remote / last_path`.
- `scripts/fetch-ghidra.ps1` pins Ghidra 12.2 (build 20261016), Temurin JDK 25.0.5.1+2, pyghidra 3.2.0, jpype1 1.8.1 and packaging 26.4 with SHA-256 hashes.
- This is a general-purpose reverse-engineering tool. Use it only on software, firmware and hardware you own or are legally authorized to analyze, and follow local laws.
- The tool launches and debugs arbitrary programs by design, effectively executing them with your user privileges; only use it on targets you trust or are authorized to test.
- The analysis agent only contacts the model backend you configure when you send a message, and shares current tool results with that provider. Local Ollama / LM Studio and the bundled small model keep inference on this machine. "Quick Overview" is fully offline.
