# TakeApart reverse core design

## Goal

The reverse core turns functions, instructions, basic blocks, call edges and cross-layer locations into reviewable evidence. Each result keeps its source, address, confidence and truncation state so a reviewer can follow a path from a schematic or device tree to a concrete binary location.

## Implementation boundary

- `takeapart/reverse_core.py` provides function dossiers, stable function IDs, call relations and explicit external or unknown nodes.
- `takeapart/cfg_core.py` provides bounded instruction IR, basic blocks, control-flow edges, direct calls, register access and reaching-definition data flow over an already supplied byte window.
- `takeapart/evidence_graph.py` joins hardware, device-tree, MMIO, function, CFG-block and data-flow facts into one evidence graph.
- `/api/static/cfg` and the assistant `cfg` tool expose the independent CFG result. The four-layer pipeline reads bounded windows only for functions already observed by MMIO analysis.
- `/api/static/native-header` reads only a bounded fixed ELF header so architecture, entry and runtime base can be checked before Ghidra starts. It never maps segments or executes the file.
- `/api/static/native-analyze` and the `native_scan` assistant tool use TakeApart's own local loader. Within a 16 MiB window it parses ELF, PE or a caller-specified raw image, indexes segments, symbols, strings, direct call targets and `/dev` or `/sys` hardware-path leads, then sends function windows to `cfg_core`. Hardware paths are marked `string_literal/inferred`, so they are not presented as dynamic behavior. It does not start Ghidra, execute the sample or copy a complete image into the report.
- `/api/agent/skills` and the `reverse_skill_plan` assistant tool expose a TakeApart-owned offline workflow catalog. They generate tool and evidence steps without loading external prompt or skill packs.
- The firmware container index reads only RKFW, RKAF and FIT headers, then records partition names, offsets and sizes in the same evidence graph. It is capped at 32 partitions and never extracts the whole image.

## Algorithm lineage and independent implementation

The REA audit informed the evidence-ledger, explicit-unknown and bounded-workflow concepts. The IDA audit informed publicly observable reverse-engineering concepts such as disassembly, cross-references, control-flow graphs and register data flow. The implementation uses TakeApart-owned Python structures and the Capstone decoding interface. It does not copy IDA, REA or Ghidra source, plugin code or private implementation.

## Evidence rules

- Direct branches and calls retain their target addresses.
- Indirect branches, out-of-window targets, unsupported architectures and unresolved register uses remain explicit unknown evidence with lower confidence.
- Call graphs expose `coverage.status`, `limited_directions`, `limitations` and `discovery`. When a provider does not declare coverage, the result stays `unknown` instead of treating an empty list as proof that there are no calls.
- Reaching definitions retain multiple definitions at CFG joins. Memory aliases, stack slots and flags are not guessed without evidence.
- Byte windows, instruction counts, blocks, edges, data-flow facts and text are all bounded. Results expose `truncated` when a cap is reached.

## Known limits

The local loader provides bounded ELF, PE and raw-image triage, while instruction decoding supports x86/x64, ARM/Thumb, ARM64 and RISC-V. MIPS, PPC and full C decompilation still use the Ghidra path. Symbols, strings, direct calls and pointer-style string references are reviewable leads. Indirect calls, jump tables, memory aliases and full decompilation remain explicit unknown or partial results. The data-flow output supports review and triage and does not replace manual review or real hardware validation.
