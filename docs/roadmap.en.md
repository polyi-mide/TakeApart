# TakeApart roadmap and audit notes

This roadmap follows the real reverse-engineering workflow. The priorities are a closed evidence loop, explainable failures, bounded handling of untrusted inputs, and predictable long-running behavior.

## Already strengthened

- Large firmware scans preserve structural containers such as RKFW/RKAF, FIT, UBI and ext4 when hit limits are reached.
- Altium OLE streams are checked before reading. A single stream above 128 MiB or a single open above 256 MiB of materialized OLE data is rejected. Multi-page projects still cap the manifest at 64 documents and cumulative document reads at 768 MiB.
- ext, SquashFS, UBI and JFFS2 extraction use bounded read windows. tar and ZIP extraction enforce central-directory, compression-ratio, output, path and deadline limits and use atomic temporary files.
- Rootfs correlation scans cap visited files, bytes and wall time, and report truncation and stop reasons.
- The local resource panel reports the process tree working set and releases idle caches without closing an active static, debug or hardware session.
- The assistant applies request deadlines, endpoint checks, redaction and bounded context. The embedded 0.5B assistant is retired. The separate model-test runner accepts only one-shot local llama.cpp CLI runners and rejects llama-server, Ollama, network and plugin options.
- Non-upload API bodies are capped at 64 MiB by default, with lower assistant/model-edit limits and a 128 MiB cumulative in-flight body budget. Heavy tasks fail fast with HTTP 429 when their single-task gate is busy.
- Uploads use 16 GiB per-file and 16.5 GiB shared staging budgets with streaming, `.part` files and atomic replacement.
- Model metadata rendering is cancellable and chunked. `.rkllm` extension-only recognition remains explicitly low confidence.
- CI and offline smoke tests cover documentation, model formats, resources, assistant transport, hardware limits, red-team input boundaries and firmware ordering.
- Non-upload API bodies have a 64 MiB default chunked limit and a 128 MiB process-wide in-flight buffer budget. Assistant, model-edit, firmware and model heavy routes fail fast with 429 when their budget or single-task gate is busy.
- The direct debug-expression route reuses the assistant side-effect check for assignments, increments, decrements, function calls and function-pointer calls. Batch execution only parallelizes low-peak read-only tools, keeping deep firmware, model and full-chain work serial.
- MCP services allow at most four concurrent calls and 8 MiB JSON-RPC lines. The model-test runner has no downloader. Its CLI input, output and temporary directory remain bounded.
- The P0 evidence graph now has a bounded RKFW/RKAF/FIT partition index with names, source offsets and lengths. It does not copy a whole update image.
- Source-checkout runtime data defaults to `%LOCALAPPDATA%\\TakeApart\\data` on Windows. Portable bundles keep their bundled `data\\`, and an absolute `TAKEAPART_DATA_DIR` override is supported. Firmware extraction, Ghidra projects, assistant sessions and desktop logs use the same boundary.
- Evidence graph nodes and edges now use the fixed provenance vocabulary `observed`, `provider`, `inferred` and `unknown`. A bounded graph-diff helper reports additions, removals, field changes, summary counts and truncation without reading source files.
- The native CFG only emits a low-confidence `candidate` for a clearly observed register-immediate write followed by an indirect call or jump. Unresolved targets remain `unknown`, so a guess cannot become a hard edge.
- Read-only firmware, hardware, model, decompilation and CFG assistant tools now carry bounded `evidence_refs` with `evidence_id`, source, address/offset, confidence, provenance and an explicit unknown reason.
- Remote OpenAI-compatible assistant requests use structured tool summaries and `evidence_refs` by default. Absolute local paths, raw strings and decompiler text stay local unless the settings dialog records a second confirmation. Local Ollama and LM Studio endpoints may keep full context.
- The resource endpoint now reports current/peak working set, cumulative CPU time, a bounded child-process count with truncation status, tracked-process state, the last cleanup result and only verifiable stale tracked entries, avoiding guesses about orphan processes.
- Windows launchers install a `KILL_ON_JOB_CLOSE` Job Object, so Ghidra, GDB, model runners and MCP children are reclaimed with the parent process. Deployments can set `TAKEAPART_JOB_MEMORY_LIMIT_MB` to a 256–65536 MiB process-group hard cap. Invalid values fall back to no cap.
- Pipeline inputs now carry bounded content identities. Small files use full SHA-256, large files use an explicitly marked first/last sample, and directories use a bounded manifest. Evidence graphs retain legacy IDs for compatibility.
- `/api/static/cfg` uses the same content identity. If the target path is unavailable it falls back to a clearly marked `partial` byte-window digest, so absolute paths do not become CFG evidence IDs.
- `/api/pipeline/diff` and `version_diff.py` compare board pins, device-tree peripherals, firmware partitions/MMIO/CFG, models and the rootfs binary index, while also including the evidence-graph diff.
- The evidence graph UI filters by keyword, layer, provenance and minimum confidence. It shows 16 nodes per layer by default, expands to at most 64, clearly reports server-side truncation, lets users inspect full evidence chains from nodes and edges, and limits graph zoom to 50%–200%.
- Firmware scan results use a bounded collapsible tree for top-level containers, partitions and nested files. Original offsets and sizes, parent provenance and explicit verified/unverified status are retained without inventing checksum results.
- The offline red-team mutation harness records elapsed time, RSS, rejection reasons, archive output boundaries and truncation for each synthetic mutation.
- Full-chain runs atomically save bounded `session_*.json` manifests in application data with input identities, replay parameters, stage summaries, evidence-graph counts and errors. They are listed and loaded through `/api/pipeline/sessions`; `POST /api/pipeline/sessions/{id}/resume` revalidates input identities and performs a controlled full-pipeline rerun, requiring explicit approval when inputs changed.
- `takeapart/extensions.py` provides a read-only extension contract and is exposed through `/api/extensions` with built-in `file_identity`, `chip_hint`, `probe_recommendation` and `report_summary` adapters. An extension receives only a file below an explicit allowed root, bounded reads and a bounded evidence sink. It gets no arbitrary file handle, write path or dynamic import entry. Extension integration smoke covers traversal, missing files, sensitive configuration paths and output budgets.
- `/api/tasks` aggregates bounded lifecycle state for static analysis, GDB, hardware probes, MCP, the full pipeline and extensions, with stable IDs for external subsystems. The retired embedded 0.5B assistant is no longer started or downloaded. Model-file auditing remains available.
- Read-only ext4 extraction handles bigalloc extent address conversion and bounded inline_data. Encrypted ext4 files are skipped with an explicit reason when no key is supplied, rather than emitting fabricated plaintext.

## Implemented locally and validation limits

### P0 Hardware-to-software evidence graph

The second stage is implemented in `takeapart/evidence_graph.py`. Pipeline hops, finding locations, pinctrl/netlist details, Ghidra function indexes and RKFW/RKAF/FIT partition indexes receive bounded graph nodes and edges with stable `evidence_id` values, source paths, addresses, offsets, confidence and provenance. A bounded helper also compares two already-built graphs. `takeapart/reverse_core.py` additionally turns static function and `func_rel` records into bounded function dossiers, call edges, explicit external unknown nodes and reviewable fan-in/fan-out data. The `/api/static/reverse` route and the assistant `reverse_graph` tool reuse that result. `takeapart/cfg_core.py`, `/api/static/cfg` and the assistant `cfg` tool add independent instruction IR, basic blocks, control-flow edges, register summaries, reaching-definition data flow and explicitly labelled indirect-control-flow candidates. The four-layer pipeline now connects MMIO functions to CFG blocks and data-flow evidence. Future work may add more evidence providers without changing stable IDs or provenance labels.

Each step from a designator or SWD test point to a network, device-tree node, firmware partition and function address should remain independently reviewable. See the [reverse core design](reverse_core.en.md) for algorithm boundaries and implementation provenance.

### P1 Layered firmware view

Every bounded hit is retained while top-level containers, partitions and nested files are presented as a collapsible hierarchy. RKFW/RKAF partitions, FIT nodes and UBI volumes expose parent offsets, lengths, checksum state and the next scan entry point. Nodes beyond the budget show an explicit truncation state.

### P1 Assistant evidence and permissions

Assistant answers should continue to include paths, designators, device-tree nodes, addresses or model names. Cloud models should receive summaries by default. Full strings, plaintext credential findings and large decompilations should require explicit approval. Write, remote and SWD operations should leave exportable approval records.

### P1 Runtime reliability

`lifecycle.TaskRegistry`, `/api/tasks` and the frontend task status chip now provide bounded state, progress and error records for static analysis, GDB, probes, MCP, the pipeline and extensions. The embedded 0.5B assistant is retired while model-file auditing remains available. CI covers task state, provider boundaries and probe recommendations. Real-tool startup and cleanup still require the corresponding environment.

### P2 Extension interfaces

The first stable read-only contract is in `takeapart/extensions.py`. File identity, chip hints, probe recommendations and report summaries are available through `/api/extensions`, and future adapters may register an `ExtensionSpec` with an in-process read-only runner. Inputs must stay below explicit allowed roots, and plugins can declare only input types, resource budgets and evidence output. The interface does not load Python code dynamically from the network or configuration.

## Still requiring real hardware or external validation

- OpenOCD, pyOCD and J-Link need the corresponding probe, driver, target chip and power conditions. Offline probe simulations cover lifecycle and parameter handling only.
- Encrypted UBIFS validation requires a matching 64-byte master key. The project does not recover or guess keys.
- Peak memory for Ghidra/JDK, large Altium files and production rootfs images still depends on input scale and should be recorded with representative samples.
- Cloud model use still requires an explicit provider and key. Network checks reduce common SSRF paths but do not replace organizational egress controls or data-classification approval.
