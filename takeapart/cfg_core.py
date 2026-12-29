"""Independent, bounded instruction IR and control-flow recovery.

The module consumes bytes that the caller already obtained.  It never opens a
file, invokes a process, or asks Ghidra/IDA for a result.  Capstone is used as
an instruction decoder when available, while unsupported architectures return
an explicit unknown result.  The output is deliberately conservative because
linear decoding can encounter inline data and indirect branches.
"""

from __future__ import annotations

import hashlib
import itertools
import re
from collections import defaultdict

try:
    import capstone
except Exception:  # pragma: no cover - optional runtime dependency
    capstone = None


MAX_INPUT_BYTES = 4 * 1024 * 1024
MAX_INSTRUCTIONS = 50_000
MAX_BLOCKS = 12_000
MAX_EDGES = 50_000
MAX_TEXT = 240
MAX_REGISTERS = 24
MAX_DATAFLOW_LINKS = 20_000
MAX_DATAFLOW_UNKNOWN = 4_000
MAX_DATAFLOW_REGISTERS = 128
MAX_DATAFLOW_ITERATIONS = 12
_ADDR_MAX = (1 << 64) - 1


_ARCHES = {
    "x86-64": ("x86", "64"),
    "x64": ("x86", "64"),
    "amd64": ("x86", "64"),
    "x86": ("x86", "32"),
    "x86-32": ("x86", "32"),
    "i386": ("x86", "32"),
    "arm64": ("arm64", ""),
    "aarch64": ("arm64", ""),
    "arm": ("arm", "arm"),
    "arm32": ("arm", "arm"),
    "thumb": ("arm", "thumb"),
    "arm-thumb": ("arm", "thumb"),
    "riscv32": ("riscv", "32"),
    "rv32": ("riscv", "32"),
    "riscv64": ("riscv", "64"),
    "rv64": ("riscv", "64"),
}

_CONTROL_MNEMONICS = {
    "x86": {"return": {"ret", "retf", "iret", "iretd", "iretq"},
            "unconditional": {"jmp"},
            "call": {"call"}},
    "arm64": {"return": {"ret", "eret", "drps"},
              "unconditional": {"b", "br", "braa", "brab", "blr", "blraa", "blrab"},
              "call": {"bl", "blr", "blraa", "blrab"}},
    "arm": {"return": {"bx", "pop", "subs"},
            "unconditional": {"b", "bx", "blx"},
            "call": {"bl", "blx"}},
    "riscv": {"return": {"ret", "mret", "sret", "uret"},
              "unconditional": {"j", "jr", "jalr"},
              "call": {"call", "jal", "jalr"}},
}


def _bounded_int(value, default, maximum, minimum=1):
    try:
        value = int(value)
    except (TypeError, ValueError, OverflowError):
        value = int(default)
    return max(int(minimum), min(value, int(maximum)))


def _safe_text(value, limit=MAX_TEXT):
    text = str(value or "").replace("\x00", "").strip()
    text = "".join(ch for ch in text if ord(ch) >= 0x20 or ch in "\t\r\n")
    return text[: max(0, int(limit))]


def _safe_addr(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, float):
        if not value.is_integer():
            return None
    try:
        value = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return value if 0 <= value <= _ADDR_MAX else None


def _source_id(source):
    text = _safe_text(source, 1024).replace("\\", "/").casefold()
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:20]


def _evidence_id(source, kind, address, payload=""):
    addr = _safe_addr(address)
    text = "|".join((_source_id(source), _safe_text(kind, 64),
                     f"0x{addr:x}" if addr is not None else "?",
                     _safe_text(payload, 120)))
    return "ir-" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:20]


def _normalise_arch(arch):
    raw = _safe_text(arch, 80).strip().lower()
    if raw in _ARCHES:
        return raw, _ARCHES[raw]
    if "aarch64" in raw or "arm64" in raw:
        return "arm64", _ARCHES["arm64"]
    if "x86" in raw or "metapc" in raw or "amd64" in raw:
        return "x86-64", _ARCHES["x86-64"]
    if ("armv8-a" in raw or "armv8a" in raw
            or (raw.startswith("arm:") and ":64:" in raw)):
        return "arm64", _ARCHES["arm64"]
    if raw.startswith("arm") or "cortex" in raw:
        if "thumb" in raw or "v7-m" in raw or "v8-m" in raw:
            return "thumb", _ARCHES["thumb"]
        return "arm", _ARCHES["arm"]
    if "riscv" in raw:
        return ("riscv64", _ARCHES["riscv64"]) if "64" in raw else ("riscv32", _ARCHES["riscv32"])
    return raw, None


def _decoder(arch):
    if capstone is None:
        return None, "capstone 不可用"
    name, spec = _normalise_arch(arch)
    if spec is None:
        return None, f"暂不支持架构 {name or '?'}"
    family, mode = spec
    try:
        if family == "x86":
            cs_mode = capstone.CS_MODE_64 if mode == "64" else capstone.CS_MODE_32
            decoder = capstone.Cs(capstone.CS_ARCH_X86, cs_mode)
        elif family == "arm64":
            decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        elif family == "arm":
            cs_mode = capstone.CS_MODE_THUMB if mode == "thumb" else capstone.CS_MODE_ARM
            decoder = capstone.Cs(capstone.CS_ARCH_ARM, cs_mode)
        elif family == "riscv":
            mode_name = "CS_MODE_RISCV64" if mode == "64" else "CS_MODE_RISCV32"
            cs_mode = getattr(capstone, mode_name, None)
            if cs_mode is None:
                return None, f"当前 Capstone 不支持 {name or 'RISC-V'} 模式"
            decoder = capstone.Cs(capstone.CS_ARCH_RISCV, cs_mode)
        else:
            return None, f"暂不支持架构 {name or '?'}"
        decoder.detail = True
        return decoder, ""
    except Exception as exc:
        return None, f"无法初始化 {name or '?'} 解码器: {_safe_text(exc, 160)}"


def _group(insn, group):
    try:
        return bool(insn.group(group))
    except Exception:
        return False


def _branch_kind(insn, family):
    mnemonic = _safe_text(getattr(insn, "mnemonic", ""), 40).lower()
    groups = getattr(capstone, "CS_GRP_JUMP", None) if capstone else None
    if capstone and groups is not None and _group(insn, getattr(capstone, "CS_GRP_RET", -1)):
        return "return"
    control = _CONTROL_MNEMONICS.get(family, {})
    if mnemonic in control.get("return", ()):
        return "return"
    if capstone and _group(insn, getattr(capstone, "CS_GRP_CALL", -1)):
        return "call"
    if mnemonic in control.get("call", ()):
        return "call"
    if capstone and groups is not None and _group(insn, groups):
        return "conditional" if _is_conditional(mnemonic, family) else "unconditional"
    if mnemonic in control.get("unconditional", ()):
        return "unconditional"
    if family == "x86" and (mnemonic.startswith("j") or mnemonic in {"loop", "loope", "loopne"}):
        return "conditional" if mnemonic != "jmp" else "unconditional"
    if family in {"arm", "arm64"} and mnemonic.startswith("b"):
        return "conditional" if mnemonic not in control.get("unconditional", ()) else "unconditional"
    return "normal"


def _is_conditional(mnemonic, family):
    if family == "x86":
        return ((mnemonic.startswith("j") and mnemonic != "jmp")
                or mnemonic in {"loop", "loope", "loopne"})
    if family in {"arm", "arm64"}:
        return (mnemonic.startswith("b.")
                or (mnemonic.startswith("b") and mnemonic not in {"b", "br", "blr"})
                or mnemonic in {"cbz", "cbnz", "tbz", "tbnz"})
    if family == "riscv":
        return mnemonic in {"beq", "bne", "blt", "bge", "bltu", "bgeu",
                            "beqz", "bnez", "bgez", "bltz", "bgtz", "blez",
                            "c.beqz", "c.bnez"}
    return False


def _immediate_target(insn):
    if capstone is None:
        return None
    try:
        immediate_type = capstone.CS_OP_IMM
        for operand in insn.operands:
            if operand.type == immediate_type:
                return _safe_addr(operand.imm)
    except Exception:
        pass
    return None


def _register_access(insn):
    reads, writes = [], []
    try:
        access_read = getattr(capstone, "CS_AC_READ", 1)
        access_write = getattr(capstone, "CS_AC_WRITE", 2)
        mnemonic = _safe_text(getattr(insn, "mnemonic", ""), 40).lower()
        # Some Capstone releases expose RISC-V operands without the optional
        # ``access`` attribute. Keep conservative facts instead of silently
        # dropping every register from the instruction.
        branch_only = (mnemonic.startswith(("b", "j", "c.b"))
                       or mnemonic in {"ret", "call", "jal", "jalr", "ecall", "ebreak"})
        store_mnemonics = {"sb", "sh", "sw", "sd", "c.sb", "c.sh", "c.sw", "c.sd",
                           "fsb", "fsh", "fsw", "fsd"}
        is_store = mnemonic in store_mnemonics
        for index, operand in enumerate(insn.operands):
            reg = 0
            if getattr(operand, "type", None) == getattr(capstone, "CS_OP_REG", 1):
                reg = operand.reg
                access = int(getattr(operand, "access", 0) or 0)
                if access & access_read or (not access and (branch_only or is_store or index > 0)):
                    reads.append(insn.reg_name(reg))
                if access & access_write or (not access and index == 0 and not branch_only and not is_store):
                    writes.append(insn.reg_name(reg))
            elif getattr(operand, "type", None) == getattr(capstone, "CS_OP_MEM", 3):
                mem = operand.mem
                for reg in (getattr(mem, "base", 0), getattr(mem, "index", 0)):
                    if reg:
                        reads.append(insn.reg_name(reg))
                access = int(getattr(operand, "access", 0) or 0)
                if access & access_write or (not access and mnemonic in store_mnemonics):
                    writes.append("[memory]")
                elif access & access_read or not access:
                    reads.append("[memory]")
    except Exception:
        # Preserve facts collected before a malformed operand.
        pass
    return sorted(set(_safe_text(x, 40) for x in reads if x))[:MAX_REGISTERS], sorted(
        set(_safe_text(x, 40) for x in writes if x))[:MAX_REGISTERS]


def _constant_write(insn):
    """Return a deliberately narrow register-immediate assignment.

    This is only used to seed a local, single-path candidate for an indirect
    transfer. Arithmetic, memory loads and multi-instruction address
    formation stay unresolved so a guessed jump target never becomes a hard
    CFG edge.
    """
    if capstone is None:
        return None
    mnemonic = _safe_text(getattr(insn, "mnemonic", ""), 40).lower()
    if not (mnemonic.startswith("mov") or mnemonic in {"li", "lui"}):
        return None
    try:
        operands = list(insn.operands)
        if len(operands) < 2:
            return None
        reg_type = getattr(capstone, "CS_OP_REG", 1)
        imm_type = getattr(capstone, "CS_OP_IMM", 2)
        if operands[0].type != reg_type or operands[1].type != imm_type:
            return None
        register = _safe_text(insn.reg_name(operands[0].reg), 40).lower()
        value = _safe_addr(operands[1].imm)
        if not register or value is None:
            return None
        return {"register": register, "value": value}
    except Exception:
        return None


def _indirect_register(insn):
    """Return the register operand of an indirect control transfer, if any."""
    if capstone is None:
        return None
    try:
        reg_type = getattr(capstone, "CS_OP_REG", 1)
        for operand in insn.operands:
            if operand.type == reg_type:
                name = _safe_text(insn.reg_name(operand.reg), 40).lower()
                if name:
                    return name
    except Exception:
        pass
    return None


def _instruction_record(insn, source, family):
    address = _safe_addr(getattr(insn, "address", None))
    raw = bytes(getattr(insn, "bytes", b""))
    mnemonic = _safe_text(getattr(insn, "mnemonic", ""), 40)
    op_str = _safe_text(getattr(insn, "op_str", ""), MAX_TEXT)
    kind = _branch_kind(insn, family)
    target = _immediate_target(insn) if kind in {"call", "conditional", "unconditional"} else None
    reads, writes = _register_access(insn)
    constant_write = _constant_write(insn)
    indirect_register = (_indirect_register(insn)
                         if target is None and kind in {"call", "conditional", "unconditional"}
                         else None)
    return {
        "evidence_id": _evidence_id(source, "instruction", address, raw.hex()),
        "address": address,
        "size": len(raw),
        "bytes": raw.hex(),
        "mnemonic": mnemonic,
        "op_str": op_str,
        "text": (mnemonic + (" " + op_str if op_str else ""))[:MAX_TEXT],
        "kind": kind,
        "target": target,
        "target_status": "resolved" if target is not None else ("unknown" if indirect_register else "none"),
        "indirect_register": indirect_register,
        "constant_write": constant_write,
        "reads": reads,
        "writes": writes,
        "confidence": 0.82 if kind != "normal" else 0.74,
    }


def _make_edge(source, target, kind, confidence, evidence=""):
    return {
        "evidence_id": _evidence_id(source, "cfg-edge", target, f"{kind}|{evidence}"),
        "source": source,
        "target": target,
        "kind": _safe_text(kind, 40),
        "confidence": round(max(0.0, min(1.0, float(confidence))), 3),
        "evidence": _safe_text(evidence, 80),
    }


def _dataflow_id(source, definition, use, register, kind="use-def"):
    """Return a stable identifier for a register data-flow fact."""
    def_addr = definition.get("address") if isinstance(definition, dict) else None
    use_addr = use.get("address") if isinstance(use, dict) else None
    payload = "|".join((_safe_text(register, 40), f"0x{_safe_addr(use_addr) or 0:x}",
                        kind, f"0x{_safe_addr(def_addr) or 0:x}"))
    return _evidence_id(source, "dataflow", use_addr, payload)


def _recover_recursive_paths(decoder, raw, base, entry, family, source,
                             max_instructions, max_edges):
    """Recover reachable instruction paths without decoding branch-over data.

    The original implementation decoded a contiguous window until the first
    return. That is useful as a quick preview, but an unconditional branch can
    skip an inline literal pool and make the skipped bytes look like code.
    This bounded work-list walker follows only reachable direct targets and
    fall-through paths. Indirect transfers remain explicit unknown evidence.
    """
    decoded = {}
    pending = [entry]
    queued = {entry}
    block_starts = {entry}
    edge_specs = []
    calls = []
    unknown = []
    decode_error = ""
    truncated = False
    window_end = base + len(raw)

    def in_window(address):
        return base <= address < window_end

    def enqueue(address):
        if in_window(address) and address not in decoded and address not in queued:
            queued.add(address)
            pending.append(address)

    while pending and len(decoded) < max_instructions:
        start = pending.pop(0)
        if start in decoded or not in_window(start):
            continue
        pc = start
        # Keep candidate resolution path-local. A value learned on one branch
        # must never leak into a sibling path and turn a guess into a false
        # hard edge.
        local_constants = {}
        while len(decoded) < max_instructions and in_window(pc):
            if pc in decoded:
                block_starts.add(pc)
                break
            offset = pc - base
            try:
                decoded_insn = next(decoder.disasm(raw[offset:offset + 32], pc, count=1), None)
            except Exception as exc:
                decode_error = decode_error or _safe_text(exc, 180)
                unknown.append({"address": pc, "kind": "decode_error",
                                "evidence_id": _evidence_id(source, "decode", pc),
                                "confidence": 0.2})
                break
            if decoded_insn is None or int(getattr(decoded_insn, "size", 0) or 0) <= 0:
                decode_error = decode_error or f"无法解码 0x{pc:x}"
                unknown.append({"address": pc, "kind": "decode_error",
                                "evidence_id": _evidence_id(source, "decode", pc),
                                "confidence": 0.2})
                break
            record = _instruction_record(decoded_insn, source, family)
            size = int(record.get("size") or 0)
            if size <= 0:
                break
            decoded[pc] = record
            next_addr = pc + size
            kind = record.get("kind")
            target = record.get("target")
            target_status = record.get("target_status") or "none"
            indirect_register = record.get("indirect_register")
            if target is None and indirect_register:
                candidate = local_constants.get(indirect_register)
                if candidate is not None:
                    target = candidate
                    target_status = "candidate"
                    record["candidate_target"] = candidate
                    record["target_status"] = "candidate"

            if kind == "call":
                if target is not None:
                    call_kind = "candidate" if target_status == "candidate" else "direct"
                    calls.append({"source": pc, "target": target, "kind": call_kind,
                                  "status": target_status,
                                  "evidence_id": record["evidence_id"],
                                  "confidence": 0.58 if call_kind == "candidate" else 0.86})
                else:
                    unknown.append({"address": pc, "kind": "indirect_call",
                                    "status": "unknown",
                                    "register": indirect_register,
                                    "evidence_id": record["evidence_id"], "confidence": 0.34})
                local_constants.clear()
                if not in_window(next_addr):
                    break
                pc = next_addr
                continue

            if kind == "return":
                break

            if kind in {"conditional", "unconditional"}:
                if target is None:
                    unknown.append({"address": pc,
                                    "kind": "indirect_branch",
                                    "evidence_id": record["evidence_id"],
                                    "confidence": 0.32})
                elif in_window(target):
                    block_starts.add(target)
                    edge_kind = "candidate" if target_status == "candidate" else "branch"
                    edge_confidence = 0.58 if edge_kind == "candidate" else 0.84
                    edge_specs.append((pc, target, edge_kind, edge_confidence,
                                       record["evidence_id"]))
                    enqueue(target)
                else:
                    unknown.append({"address": pc, "target": target,
                                    "kind": "candidate_out_of_window" if target_status == "candidate" else "out_of_window",
                                    "status": target_status,
                                    "register": indirect_register,
                                    "evidence_id": record["evidence_id"],
                                    "confidence": 0.3 if target_status == "candidate" else 0.4})
                if kind == "conditional" and in_window(next_addr):
                    block_starts.add(next_addr)
                    edge_specs.append((pc, next_addr, "fallthrough", 0.78,
                                       record["evidence_id"]))
                    enqueue(next_addr)
                break

            # A later write invalidates a previous local constant. The
            # narrow constant-write fact is retained only for straight-line
            # candidate resolution.
            for register in record.get("writes") or ():
                local_constants.pop(_safe_text(register, 40).lower(), None)
            constant_write = record.get("constant_write")
            if isinstance(constant_write, dict):
                register = _safe_text(constant_write.get("register"), 40).lower()
                value = _safe_addr(constant_write.get("value"))
                if register and value is not None:
                    local_constants[register] = value
            if not in_window(next_addr):
                break
            pc = next_addr

    if pending or len(decoded) >= max_instructions:
        truncated = True
    return (sorted(decoded.values(), key=lambda row: row.get("address", 0)),
            sorted(block_starts), edge_specs, calls, unknown, decode_error, truncated)


def _build_dataflow(instructions, blocks, edges, source):
    """Build conservative, bounded register reaching-definition evidence.

    This is intentionally a small analysis layer. It propagates register
    definitions across the recovered CFG, unions definitions at joins and
    leaves unresolved reads explicit. Memory aliases, flags and stack slots
    remain outside the model and are represented by the existing memory marker
    in instruction reads/writes.
    """
    empty = {"links": [], "unknown": [], "registers": [], "iterations": 0,
             "truncated": False, "method": "bounded-reaching-definitions-v1"}
    if not instructions or not blocks:
        return empty
    by_instruction = {row.get("evidence_id"): row for row in instructions
                      if isinstance(row, dict) and row.get("evidence_id")}
    block_by_id = {row.get("evidence_id"): row for row in blocks
                   if isinstance(row, dict) and row.get("evidence_id")}
    block_index = {row.get("evidence_id"): idx for idx, row in enumerate(blocks)}
    successors = {bid: [] for bid in block_by_id}
    predecessors = {bid: [] for bid in block_by_id}
    for edge in edges or ():
        if not isinstance(edge, dict):
            continue
        src, dst = edge.get("source"), edge.get("target")
        if src not in block_by_id or dst not in block_by_id:
            continue
        if dst not in successors[src]:
            successors[src].append(dst)
        if src not in predecessors[dst]:
            predecessors[dst].append(src)
    for values in successors.values():
        values.sort(key=lambda value: block_index.get(value, 0))
    for values in predecessors.values():
        values.sort(key=lambda value: block_index.get(value, 0))

    # Keep only architectural registers. Memory is intentionally excluded
    # from reaching definitions because an address-independent byte marker is
    # not a safe alias model.
    def register_names(row, field):
        values = row.get(field) if isinstance(row, dict) else ()
        out = []
        for value in values or ():
            name = _safe_text(value, 40).lower()
            if name and name != "[memory]" and name not in out:
                out.append(name)
        return out[:MAX_REGISTERS]

    def merge_env(items):
        merged = {}
        for env in items:
            for register, defs in (env or {}).items():
                bucket = merged.setdefault(register, set())
                bucket.update(defs)
                if len(bucket) > MAX_DATAFLOW_LINKS:
                    # Preserve deterministic low addresses when hostile input
                    # creates a giant join. The outer result records truncation.
                    merged[register] = set(sorted(bucket)[:MAX_DATAFLOW_LINKS])
        return merged

    # Block order is deterministic and bounded. A fixed point handles loops,
    # while the iteration cap prevents a malformed CFG from monopolising the
    # request thread.
    in_env = {bid: {} for bid in block_by_id}
    out_env = {bid: {} for bid in block_by_id}
    changed = True
    iterations = 0
    while changed and iterations < MAX_DATAFLOW_ITERATIONS:
        changed = False
        iterations += 1
        for block in blocks:
            bid = block.get("evidence_id")
            if bid not in block_by_id:
                continue
            incoming = [out_env[item] for item in predecessors.get(bid, ())]
            current_in = merge_env(incoming)
            if current_in != in_env[bid]:
                in_env[bid] = current_in
                changed = True
            env = {key: set(value) for key, value in current_in.items()}
            for iid in block.get("instructions") or ():
                row = by_instruction.get(iid)
                if not row:
                    continue
                for register in register_names(row, "writes"):
                    env[register] = {iid}
            if env != out_env[bid]:
                out_env[bid] = env
                changed = True

    links = []
    unknown = []
    register_stats = defaultdict(lambda: {"definitions": 0, "uses": 0,
                                           "resolved": 0, "unresolved": 0})
    truncated = iterations >= MAX_DATAFLOW_ITERATIONS and changed
    for block in blocks:
        bid = block.get("evidence_id")
        env = {key: set(value) for key, value in in_env.get(bid, {}).items()}
        for iid in block.get("instructions") or ():
            row = by_instruction.get(iid)
            if not row:
                continue
            for register in register_names(row, "reads"):
                stat = register_stats[register]
                stat["uses"] += 1
                definitions = sorted(env.get(register, ()),
                                     key=lambda value: (
                                         by_instruction.get(value, {}).get("address", 0), value))
                if not definitions:
                    stat["unresolved"] += 1
                    if len(unknown) < MAX_DATAFLOW_UNKNOWN:
                        unknown.append({
                            "evidence_id": _dataflow_id(source, {}, row, register,
                                                         "unresolved-use"),
                            "use": row.get("evidence_id"), "address": row.get("address"),
                            "register": register, "kind": "unresolved-use",
                            "confidence": 0.28,
                        })
                    else:
                        truncated = True
                else:
                    stat["resolved"] += 1
                    confidence = 0.78 if len(definitions) == 1 else 0.52
                    for definition_id in definitions:
                        definition = by_instruction.get(definition_id, {})
                        if len(links) >= MAX_DATAFLOW_LINKS:
                            truncated = True
                            break
                        links.append({
                            "evidence_id": _dataflow_id(source, definition, row, register),
                            "source": definition_id, "target": row.get("evidence_id"),
                            "definition_address": definition.get("address"),
                            "use_address": row.get("address"),
                            "register": register, "kind": "use-def",
                            "confidence": confidence,
                        })
            for register in register_names(row, "writes"):
                register_stats[register]["definitions"] += 1
                env[register] = {iid}

    registers = [{"name": name, **stats} for name, stats in
                 sorted(register_stats.items())[:MAX_DATAFLOW_REGISTERS]]
    if len(register_stats) > MAX_DATAFLOW_REGISTERS:
        truncated = True
    return {"links": links, "unknown": unknown, "registers": registers,
            "iterations": iterations, "truncated": bool(truncated),
            "method": "bounded-reaching-definitions-v1"}


_ELF_MACHINE_ARCH = {
    3: "x86",       # EM_386
    40: "arm",      # EM_ARM
    62: "x86-64",   # EM_X86_64
    183: "arm64",   # EM_AARCH64
    243: "riscv64", # EM_RISCV (ELF class decides 32/64)
}


def discover_entry_points(data, *, base=0, max_bytes=4096):
    """Inspect a bounded native header and discover an ELF entry point.

    This is a small loader-owned boundary for callers that have bytes but no
    Ghidra metadata yet. It intentionally parses only the fixed ELF header and
    never maps segments, follows offsets, or executes anything. The returned
    ``entry`` is the file's virtual address and ``runtime_entry`` additionally
    applies the caller supplied load base, which is useful for PIE/raw-memory
    views. Malformed or unsupported data is represented as a JSON-safe result.
    """
    cap = _bounded_int(max_bytes, 4096, 64 * 1024)
    try:
        if isinstance(data, (bytes, bytearray, memoryview)):
            view = memoryview(data)
            raw = bytes(view[:cap])
            truncated = len(view) > cap
        else:
            raw = bytes(itertools.islice(iter(data or ()), cap + 1))
            truncated = len(raw) > cap
            raw = raw[:cap]
    except Exception:
        return {"format": "unknown", "valid": False, "reason": "输入不是字节序列",
                "entry": None, "runtime_entry": None, "arch": "", "bits": 0,
                "endianness": "", "truncated": False}
    result = {"format": "unknown", "valid": False, "reason": "不是 ELF 文件",
              "entry": None, "runtime_entry": None, "arch": "", "bits": 0,
              "endianness": "", "machine": None, "truncated": bool(truncated)}
    if len(raw) < 16 or raw[:4] != b"\x7fELF":
        return result
    elf_class = raw[4]
    data_encoding = raw[5]
    bits = 32 if elf_class == 1 else 64 if elf_class == 2 else 0
    endian = "little" if data_encoding == 1 else "big" if data_encoding == 2 else ""
    result.update({"format": "ELF", "bits": bits, "endianness": endian})
    if not bits or not endian:
        result["reason"] = "ELF 类别或字节序无效"
        return result
    header_size = 52 if bits == 32 else 64
    if len(raw) < header_size:
        result["reason"] = "ELF 头部不完整"
        return result
    order = "little" if endian == "little" else "big"
    try:
        machine = int.from_bytes(raw[18:20], order, signed=False)
        entry_size = 4 if bits == 32 else 8
        entry = int.from_bytes(raw[24:24 + entry_size], order, signed=False)
    except Exception:
        result["reason"] = "ELF 头部字段无效"
        return result
    arch = _ELF_MACHINE_ARCH.get(machine, "")
    if machine == 243:
        arch = "riscv64" if bits == 64 else "riscv32"
    result.update({"machine": machine, "arch": arch, "entry": entry})
    load_base = _safe_addr(base)
    if load_base is None:
        load_base = 0
    runtime = entry + load_base
    if runtime > _ADDR_MAX:
        result["reason"] = "入口地址溢出"
        return result
    result["runtime_entry"] = runtime
    result["valid"] = True
    result["reason"] = "" if arch else "ELF 架构未知"
    return result


def analyze_bytes(data, *, arch="x86-64", base=0, entry=None, source="",
                  max_bytes=MAX_INPUT_BYTES, max_instructions=MAX_INSTRUCTIONS,
                  max_blocks=MAX_BLOCKS, max_edges=MAX_EDGES):
    """Decode a bounded byte window and recover conservative CFG edges.

    ``entry`` is an absolute address.  When omitted it defaults to ``base``.
    Unknown targets and decode truncation are reported explicitly in the
    result, allowing callers to distinguish an incomplete graph from a proof.
    """
    max_bytes = _bounded_int(max_bytes, MAX_INPUT_BYTES, MAX_INPUT_BYTES)
    max_instructions = _bounded_int(max_instructions, MAX_INSTRUCTIONS, MAX_INSTRUCTIONS)
    max_blocks = _bounded_int(max_blocks, MAX_BLOCKS, MAX_BLOCKS)
    max_edges = _bounded_int(max_edges, MAX_EDGES, MAX_EDGES)
    try:
        # Avoid copying a large bytearray/memoryview before applying the hard
        # window bound.  Static API callers already provide bytes, while this
        # fast path keeps direct library use from briefly allocating an
        # attacker-sized duplicate.
        if isinstance(data, (bytes, bytearray, memoryview)):
            view = memoryview(data)
            truncated_input = len(view) > max_bytes
            raw = bytes(view[:max_bytes])
        else:
            # Do not call ``bytes(data)`` on an arbitrary iterable.  A caller
            # passing a huge list/generator of integers could otherwise force
            # an attacker-sized allocation before the max_bytes budget is
            # applied.  Consume at most one sentinel item past the window.
            values = itertools.islice(iter(data or ()), max_bytes + 1)
            raw = bytes(values)
            truncated_input = len(raw) > max_bytes
            raw = raw[:max_bytes]
    except Exception:
        return {"version": 1, "decoder_available": False, "reason": "输入不是字节序列",
                "arch": _safe_text(arch, 80), "base": None, "entry": None,
                "source": _safe_text(source, 1024), "instructions": [], "blocks": [],
                "edges": [], "calls": [], "unknown": ["input"], "truncated": False,
                "dataflow": _build_dataflow([], [], [], source),
                "decode_error": "", "stats": {"instructions": 0, "blocks": 0,
                "edges": 0, "direct_calls": 0, "unknown": 1}}
    base = _safe_addr(base)
    if base is None:
        base = 0
    if raw and base > _ADDR_MAX - (len(raw) - 1):
        return {"version": 1, "decoder_available": False,
                "reason": "字节窗口地址溢出", "arch": _safe_text(arch, 80),
                "base": base, "entry": None, "source": _safe_text(source, 1024),
                "instructions": [], "blocks": [], "edges": [], "calls": [],
                "unknown": ["address"], "truncated": bool(truncated_input),
                "dataflow": _build_dataflow([], [], [], source),
                "decode_error": "", "stats": {"instructions": 0, "blocks": 0,
                "edges": 0, "direct_calls": 0, "unknown": 1}}
    entry = _safe_addr(base if entry is None else entry)
    if entry is None or entry < base or entry >= base + len(raw):
        return {"version": 1, "decoder_available": False,
                "reason": "入口地址不在提供的字节窗口内", "arch": _safe_text(arch, 80),
                "base": base, "entry": entry, "source": _safe_text(source, 1024),
                "instructions": [], "blocks": [], "edges": [], "calls": [],
                "unknown": ["entry"], "truncated": bool(truncated_input),
                "dataflow": _build_dataflow([], [], [], source),
                "decode_error": "", "stats": {"instructions": 0, "blocks": 0,
                "edges": 0, "direct_calls": 0, "unknown": 1}}
    decoder, reason = _decoder(arch)
    if decoder is None:
        return {"version": 1, "decoder_available": False, "reason": reason,
                "arch": _safe_text(arch, 80), "base": base, "entry": entry,
                "source": _safe_text(source, 1024), "instructions": [], "blocks": [],
                "edges": [], "calls": [], "unknown": ["decoder"],
                "truncated": bool(truncated_input), "decode_error": "",
                "dataflow": _build_dataflow([], [], [], source),
                "stats": {"instructions": 0, "blocks": 0, "edges": 0,
                "direct_calls": 0, "unknown": 1}}
    family = _normalise_arch(arch)[1][0]
    (instructions, boundaries, edge_specs, calls, unknown,
     decode_error, truncated_decode) = _recover_recursive_paths(
        decoder, raw, base, entry, family, source, max_instructions, max_edges)
    # ``instructions`` may be empty when the first byte is invalid.  Keep the
    # malformed window as an explicit decode result instead of indexing an
    # empty list and turning hostile input into an API 500.
    if not instructions:
        return {"version": 1, "decoder_available": True, "reason": decode_error or "没有可解码指令",
                "arch": _safe_text(arch, 80), "base": base, "entry": entry,
                "source": _safe_text(source, 1024), "instructions": [], "blocks": [],
                "edges": [], "calls": [], "unknown": ["decode"],
                "truncated": bool(truncated_input), "decode_error": decode_error,
                "dataflow": _build_dataflow([], [], [], source),
                "stats": {"instructions": 0, "blocks": 0, "edges": 0,
                "direct_calls": 0, "unknown": 1}}

    by_addr = {item["address"]: item for item in instructions}
    boundaries = sorted(x for x in boundaries if x in by_addr)
    instruction_index = {item["address"]: index for index, item in enumerate(instructions)}
    blocks = []
    block_for_address = {}
    for idx, start in enumerate(boundaries[:max_blocks]):
        start_index = instruction_index.get(start)
        stop_index = (instruction_index.get(boundaries[idx + 1])
                      if idx + 1 < len(boundaries) else len(instructions))
        if start_index is None or stop_index is None or stop_index <= start_index:
            continue
        members = instructions[start_index:stop_index]
        if not members:
            continue
        end = members[-1]["address"] + members[-1]["size"]
        bid = _evidence_id(source, "block", start, f"{end:x}")
        block = {"evidence_id": bid, "start": start, "end": end,
                 "instruction_count": len(members),
                 "instructions": [x["evidence_id"] for x in members],
                 "successors": [], "predecessors": [],
                 "confidence": 0.72 if decode_error else 0.78}
        blocks.append(block)
        for member in members:
            block_for_address[member["address"]] = bid
    # Recover ordinary sequential fallthrough between blocks created by a
    # branch target. The first block may end in a conditional branch, while a
    # later block can continue into another block without carrying an explicit
    # branch instruction. Omitting this edge loses reaching definitions at
    # joins and makes the graph look disconnected.
    instruction_by_evidence = {item["evidence_id"]: item for item in instructions}
    for index, block in enumerate(blocks[:-1]):
        next_block = blocks[index + 1]
        members = [instruction_by_evidence.get(item) for item in block["instructions"]]
        members = [item for item in members if item]
        if not members:
            continue
        last = members[-1]
        if last.get("kind") in {"return", "unconditional"}:
            continue
        if last.get("address", 0) + last.get("size", 0) == next_block.get("start"):
            edge_specs.append((last["address"], next_block["start"], "fallthrough",
                               0.74, last.get("evidence_id", "")))
    block_map = {block["evidence_id"]: block for block in blocks}
    edges = []
    seen_edges = set()
    for from_addr, target, kind, confidence, evidence in edge_specs:
        src = block_for_address.get(from_addr)
        dst = block_for_address.get(target)
        if not src or not dst:
            unknown.append({"address": from_addr, "target": target, "kind": "out_of_window",
                            "evidence_id": evidence, "confidence": 0.4})
            continue
        key = (src, dst, kind)
        if key in seen_edges or len(edges) >= max_edges:
            continue
        seen_edges.add(key)
        edge = _make_edge(src, dst, kind, confidence, evidence)
        edges.append(edge)
        block_map[src]["successors"].append(dst)
        block_map[dst]["predecessors"].append(src)
    for block in blocks:
        block["successors"] = sorted(set(block["successors"]))
        block["predecessors"] = sorted(set(block["predecessors"]))
    dataflow = _build_dataflow(instructions, blocks, edges, source)
    return {
        "version": 1,
        "decoder_available": True,
        "arch": _safe_text(arch, 80),
        "base": base,
        "entry": entry,
        "source": _safe_text(source, 1024),
        "instructions": instructions,
        "blocks": blocks,
        "edges": edges,
        "calls": calls[:max_edges],
        "unknown": unknown[:max_edges],
        "dataflow": dataflow,
        "truncated": bool(truncated_input or truncated_decode or len(blocks) >= max_blocks
                           or len(edges) >= max_edges or dataflow.get("truncated")),
        "decode_error": decode_error,
        "stats": {"instructions": len(instructions), "blocks": len(blocks),
                  "edges": len(edges), "direct_calls": len(calls),
                  "unknown": len(unknown),
                  "dataflow_links": len(dataflow.get("links") or []),
                  "dataflow_unknown": len(dataflow.get("unknown") or [])},
    }


analyze = analyze_bytes
