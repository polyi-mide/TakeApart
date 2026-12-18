"""Heuristic disassembly -> C-like pseudo code.

Not a decompiler: turns the instruction listing into readable C-shaped
statements (assignments / if-goto / calls / returns), so even code without a
decompiled function can be skimmed. Best on x86/x64, degrades gracefully on
other architectures (unknown mnemonics become comments).
"""

import re

_SIZE_RE = re.compile(
    r'^(byte|word|dword|qword|tbyte|xmmword|ymmword|oword)\s+ptr\s+', re.I)
_BARE_SIZE = re.compile(r'^(byte|word|dword|qword)\s+', re.I)
_SEG_PREFIX = re.compile(r'^(?:cs|ds|es|ss|fs|gs):', re.I)
_BRANCH_HINT = re.compile(r'^(?:short|near|far|near ptr|far ptr)\s+', re.I)
_HEX_H = re.compile(r'^([0-9][0-9a-fA-F]*)h$')
_HEX_0X = re.compile(r'^0x[0-9a-fA-F]+$')
_NUM = re.compile(r'^-?\d+$')
_LOC = re.compile(r'^loc_([0-9A-Fa-f]+)$')
_LIT = re.compile(r'^"(?:[^"\\]|\\.)*"$|^\'(?:[^\'\\]|\\.)*\'$')
_IDENT = re.compile(r'^[A-Za-z_@?$][\w@?$]*$')

_CAST = {"byte": "uint8_t", "word": "uint16_t",
         "dword": "uint32_t", "qword": "uint64_t"}

_JCC = {
    "jz": "==", "je": "==", "jnz": "!=", "jne": "!=",
    "jb": "<", "jc": "<", "jnae": "<", "jbe": "<=", "jna": "<=",
    "ja": ">", "jnbe": ">", "jae": ">=", "jnb": ">=",
    "jl": "<", "jnge": "<", "jle": "<=", "jng": "<=",
    "jg": ">", "jnle": ">", "jge": ">=", "jnl": ">=",
}
_UNSIGNED = {"jb", "jc", "jnae", "jbe", "jna", "ja", "jnbe", "jae", "jnb"}

_BINOP = {"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^"}
_SHIFT = {"shl": "<<", "shr": ">>", "sar": ">>"}
_SKIP = {"nop", "endbr32", "endbr64", "bti", "hint", "cmc", "clc", "stc", "cld", "std"}

_R64_SUBS = {
    "rax": ("rax", "eax", "ax", "al", "ah"),
    "rbx": ("rbx", "ebx", "bx", "bl", "bh"),
    "rcx": ("rcx", "ecx", "cx", "cl", "ch"),
    "rdx": ("rdx", "edx", "dx", "dl", "dh"),
    "rsi": ("rsi", "esi", "si", "sil"),
    "rdi": ("rdi", "edi", "di", "dil"),
    "rbp": ("rbp", "ebp", "bp", "bpl"),
    "rsp": ("rsp", "esp", "sp", "spl"),
}
_CANON = {}
for _full, _subs in _R64_SUBS.items():
    for _s in _subs:
        _CANON[_s] = _full
for _n in range(8, 16):
    for _suf in ("", "d", "w", "b"):
        _CANON[f"r{_n}{_suf}"] = f"r{_n}"

_ABI_REGS = {
    "win64": ("rcx", "rdx", "r8", "r9"),
    "sysv64": ("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
}
_VOLATILE = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")

_MAX_EXPR = 64


def _num(tok):
    tok = tok.strip()
    if _HEX_0X.match(tok):
        return tok.lower()
    m = _HEX_H.match(tok)
    if m:
        return "0x" + m.group(1)
    if _NUM.match(tok):
        return tok
    return None


def _disp_num(disp):
    n = _num(disp) or disp
    if n.startswith("0x"):
        try:
            return str(int(n, 16))
        except ValueError:
            return n[2:]
    return n


def _split_ops(rest):
    if not rest:
        return []
    ops, buf, depth = [], [], 0
    for ch in rest:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            ops.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        ops.append("".join(buf).strip())
    return ops


def _fmt_name(name):
    low = name.lower()
    if low.startswith("__imp_ptr_"):
        return name[10:]
    if low.startswith("__imp_"):
        return name[6:]
    m = _LOC.match(name)
    if m:
        return "loc_" + m.group(1).lower()
    return name


def _split_prefixes(op):
    """Return (size keyword or None, stripped operand)."""
    size = None
    prev = None
    op = op.strip()
    while prev != op:
        prev = op
        m = _SIZE_RE.match(op)
        if m:
            size = m.group(1).lower()
            op = op[m.end():]
            continue
        m = _BARE_SIZE.match(op)
        if m:
            size = m.group(1).lower()
            op = op[m.end():]
            continue
        op2 = _SEG_PREFIX.sub("", op)
        if op2 != op:
            op = op2
            continue
        op2 = _BRANCH_HINT.sub("", op)
        if op2 != op:
            op = op2
            continue
        op = op.strip()
    return size, op


def _strip_prefixes(op):
    return _split_prefixes(op)[1]


def _mem(inner, track=None):
    inner = (inner or "").strip()
    m = re.fullmatch(r'(rbp|ebp|rsp|esp)\s*([+-])\s*([A-Za-z_]\w*|[0-9A-Fa-f]+h|\d+)',
                     inner, re.I)
    if m:
        base, sign, disp = m.group(1).lower(), m.group(2), m.group(3)
        is_name = not (disp[0].isdigit() or (disp[0] == "-" and len(disp) > 1))
        if is_name and disp.lower() not in _CANON:
            return disp
        if not is_name:
            val = _disp_num(disp)
            if base in ("rbp", "ebp"):
                return f"var_{val}" if sign == "-" else f"arg_{val}"
            return f"stack_{val}"
    # [rbp+40h+arg_0]：自定义帧指针下 IDA 把数值位移和 DWARF 偏移名分开显示
    m = re.fullmatch(r'(rbp|ebp|rsp|esp)\s*\+\s*(?:[0-9A-Fa-f]+h|\d+)\s*\+\s*([A-Za-z_]\w*)',
                     inner, re.I)
    if m:
        return m.group(2)
    # [rbp+rax+buf] → buf[rax]
    m = re.fullmatch(r'(rbp|ebp)\s*\+\s*([A-Za-z_]\w*)\s*\+\s*([A-Za-z_]\w*)', inner, re.I)
    if m and m.group(2).lower() in _CANON:
        return f"{m.group(3)}[{m.group(2).lower()}]"
    m = re.fullmatch(r'rip\s*\+\s*(\w+)', inner, re.I)
    if m:
        return _fmt_name(m.group(1))
    m = re.fullmatch(r'(?:\w+\s*:\s*)?(\w+)\s*\+\s*(\w+)\s*\*\s*(\d+)', inner)
    if m:
        return f"*({_fmt_name(m.group(1))} + {_fmt_name(m.group(2))}*{m.group(3)})"
    m = re.fullmatch(r'(?:\w+\s*:\s*)?(\w+)\s*\+\s*(\w+)', inner)
    if m:
        a, b = m.group(1), m.group(2)
        av = _num(a) or _fmt_name(a)
        bv = _num(b) or _fmt_name(b)
        return f"*({av} + {bv})"
    m = re.fullmatch(r'(\w+)', inner)
    if m:
        name = m.group(1).lower()
        canon = _CANON.get(name)
        if track and canon and canon in track:
            e = track[canon]
            if e.startswith("(") and e.endswith(")"):
                return "*" + e
            return f"*({e})"
        return "*" + _fmt_name(m.group(1))
    inner = re.sub(r'(?<![\w$])([0-9][0-9a-fA-F]*)h(?![\w$])',
                   lambda mm: "0x" + mm.group(1), inner)
    inner = re.sub(r'\b([a-zA-Z_]\w*)\b',
                   lambda mm: _fmt_name(mm.group(1)), inner)
    return f"*({inner})"


def conv(op, addr=False, track=None):
    op = (op or "").strip()
    if not op:
        return "?"
    size, op = _split_prefixes(op)
    if op.lower().startswith("offset "):
        inner = conv(op[7:], addr=True)
        return inner if inner.startswith(("&", "*")) else "&" + inner
    n = _num(op)
    if n is not None:
        return n
    if op.startswith("[") and op.endswith("]"):
        expr = _mem(op[1:-1], track)
        if addr:
            return expr
        cast = _CAST.get(size or "")
        if cast and expr.startswith("*"):
            return f"*({cast}*)" + expr[1:]
        return expr
    if re.fullmatch(r'-?[\w$.@?]+', op):
        return _fmt_name(op)
    return op


def _cond(jcc, cmp):
    """cmp = (mnemonic, raw ops) of the preceding compare, or None."""
    low = jcc.lower()
    pol = _JCC.get(low)
    if pol is None:
        if low in ("js", "jns") and cmp:
            a = conv(cmp[1][0])
            return f"({a} < 0)" if low == "js" else f"({a} >= 0)"
        if low in ("jo", "jno"):
            return "溢出" if low == "jo" else "!溢出"
        return ""
    if not cmp:
        return ""
    mn, ops = cmp
    if len(ops) >= 2:
        a, b = conv(ops[0]), conv(ops[1])
    elif ops:
        a = b = conv(ops[0])
    else:
        return ""
    if mn == "test":
        expr = f"{a} {pol} 0" if a == b else f"({a} & {b}) {pol} 0"
    else:
        expr = f"{a} {pol} {b}"
    if low in _UNSIGNED:
        expr = "/*无符号*/ " + expr
    return expr


def _target(op):
    raw = _strip_prefixes(op.strip())
    n = _num(raw)
    if n is not None:
        try:
            return f"loc_{int(n, 0):x}"
        except ValueError:
            return f"loc_{n}"
    return _fmt_name(raw)


def _cmt(cmt):
    if not cmt:
        return ""
    cmt = " ".join(cmt.split())
    m = re.match(r"^'[^']*'\s*;\s*(.+)$", cmt)
    if m:
        cmt = m.group(1)
    if len(cmt) > 90:
        cmt = cmt[:87] + "…"
    return "  // " + cmt


def _literal(cmt):
    if not cmt:
        return None
    first = cmt.split(";")[0].strip()
    return first if _LIT.match(first) else None


def _first_ident(cmt):
    if not cmt:
        return None
    for part in cmt.split(";"):
        t = part.strip()
        if _IDENT.match(t):
            return t
    return None


def _is_stack_reg(x):
    return x in ("rsp", "esp")


def _track_get(track, reg):
    canon = _CANON.get((reg or "").lower())
    return track.get(canon) if canon else None


def _track_set(track, reg, expr):
    canon = _CANON.get((reg or "").lower())
    if not canon:
        return
    expr = (expr or "").strip()
    if not expr or len(expr) > _MAX_EXPR:
        track.pop(canon, None)
    else:
        track[canon] = expr


def _rvalue(op, track):
    raw = _strip_prefixes(op).lower()
    canon = _CANON.get(raw)
    if canon and canon in track:
        return track[canon]
    return conv(op, track=track)


def _reg_width(r):
    r = (r or "").lower()
    if re.fullmatch(r'r(?:ax|bx|cx|dx|si|di|bp|sp)|r\d+', r):
        return 64
    if re.fullmatch(r'e(?:ax|bx|cx|dx|si|di|bp|sp)|r\d+d', r):
        return 32
    if re.fullmatch(r'(?:ax|bx|cx|dx|si|di|bp|sp)|r\d+w', r):
        return 16
    return 8


def _signed_ptr(src):
    return (src.replace("*(uint8_t*)", "*(int8_t*)")
               .replace("*(uint16_t*)", "*(int16_t*)")
               .replace("*(uint32_t*)", "*(int32_t*)"))


def generate(lines, name="", start=0, end=None, is_func=True, max_insn=4000,
             abi="win64", bits=64):
    insns = []
    for l in lines or []:
        if not l.get("code"):
            continue
        text = (l.get("text") or "").strip()
        if not text:
            continue
        code, _, cmt = text.partition(";")
        code = code.strip()
        if not code:
            continue
        m = re.match(r'^(\S+)\s*(.*)$', code)
        insns.append({"ea": l.get("ea"), "mn": m.group(1).lower(),
                      "ops": _split_ops(m.group(2).strip()), "cmt": cmt.strip()})
        if len(insns) >= max_insn:
            break

    labels = set()
    label_addrs = {}
    for ins in insns:
        if ins["mn"].startswith("j") and ins["ops"]:
            t = _target(ins["ops"][0])
            if t.startswith("loc_"):
                labels.add(t)
                try:
                    label_addrs[int(t[4:], 16)] = t
                except ValueError:
                    pass

    title = name or (f"code_{start:x}" if start else "snippet")

    args_regs = set(_ABI_REGS.get(abi, ())) | {"rcx", "rdx", "r8", "r9", "rdi", "rsi"}
    params = []
    if is_func:
        for ins in insns[:48]:
            if ins["mn"] not in ("mov", "movzx", "movsx", "movsxd") or len(ins["ops"]) < 2:
                continue
            dst = _strip_prefixes(ins["ops"][0]).replace(" ", "")
            m = re.match(r'^\[\s*(?:rbp|ebp)\s*\+\s*(?:[0-9A-Fa-f]+h\s*\+\s*)?'
                         r'([A-Za-z_]\w*)\]$', dst, re.I)
            if not m:
                continue
            pname = m.group(1)
            if pname.lower() in _CANON or re.match(r'^(var|stack)_\d', pname):
                continue
            src = _strip_prefixes(ins["ops"][1]).lower()
            if src in args_regs or _CANON.get(src) in args_regs:
                if pname not in params:
                    params.append(pname)

    track = {}
    pending_cmp = None
    last_assign = None
    body = []

    for i, ins in enumerate(insns):
        mn, ops, cmt = ins["mn"], ins["ops"], ins["cmt"]
        suffix = _cmt(cmt)
        a0 = conv(ops[0]) if ops else ""
        a1 = conv(ops[1]) if len(ops) > 1 else ""

        if ins.get("ea") in label_addrs:
            if body and body[-1] != "{":
                body.append("")
            body.append(label_addrs[ins["ea"]] + ":")

        if mn in ("push", "pop", "leave"):
            continue
        if mn in ("mov", "movabs", "lea") and len(ops) == 2:
            dst_raw = _strip_prefixes(ops[0]).lower()
            src_raw = ops[1].lower()
            if dst_raw in ("rbp", "ebp") and ("rsp" in src_raw or "esp" in src_raw):
                continue
        if mn in ("mov", "movabs") and a0 in ("rbp", "ebp", "rsp", "esp") and a1 == "rsp":
            continue
        if mn in ("add", "sub") and _is_stack_reg(a0) and len(ops) == 2:
            continue
        if mn == "and" and _is_stack_reg(a0) and a1.endswith("h"):
            continue
        if mn in _SKIP:
            continue

        if mn in ("cmp", "test"):
            pending_cmp = (mn, ops)
            continue

        if mn in ("mov", "movabs"):
            if len(ops) < 2:
                continue
            dst = a0
            src = _rvalue(ops[1], track)
            lit = _literal(cmt)
            if lit:
                tgt_raw = _strip_prefixes(ops[1])
                if _IDENT.match(tgt_raw) and not _num(tgt_raw):
                    src = lit
                    suffix = ""
            if _is_stack_reg(dst):
                continue
            body.append(f"  {dst} = {src};{suffix}")
            _track_set(track, dst, src)
            last_assign = dst
            continue

        if mn in ("movzx", "movsx", "movsxd"):
            if len(ops) < 2:
                continue
            dst = a0
            src = _rvalue(ops[1], track)
            w = _reg_width(dst)
            if mn == "movzx":
                expr = src if src.startswith("*(") else f"(uint{w}_t){src}"
            elif mn == "movsxd":
                expr = f"(int64_t){src}" if not src.startswith("*(") else src
            else:
                src2 = _signed_ptr(src)
                expr = src2 if src2.startswith("*(") else f"(int{w}_t){src2}"
            if _is_stack_reg(dst):
                continue
            body.append(f"  {dst} = {expr};{suffix}")
            _track_set(track, dst, expr)
            last_assign = dst
            continue

        if mn == "lea":
            if len(ops) < 2:
                continue
            dst = a0
            raw = ops[1]
            had_mem = "[" in raw
            src = conv(raw, addr=True)
            if src.startswith("*"):
                src = src[1:]
                if src.startswith("(") and src.endswith(")"):
                    src = src[1:-1]
            elif had_mem and re.fullmatch(r'(?:var|stack|arg)_\w+', src):
                src = "&" + src
            lit = _literal(cmt)
            if lit and _IDENT.match(src):
                src = lit
                suffix = ""
            if _is_stack_reg(dst):
                continue
            body.append(f"  {dst} = {src};{suffix}")
            _track_set(track, dst, src)
            last_assign = dst
            continue

        if mn in ("cdqe", "cwde", "cbw"):
            low = {"cdqe": "eax", "cwde": "ax", "cbw": "al"}[mn]
            src = _track_get(track, low) or low
            if len(src) > 24:
                src = low
            expr = {"cdqe": f"(int64_t)(int32_t){src}",
                    "cwde": f"(int32_t)(int16_t){src}",
                    "cbw": f"(int16_t)(int8_t){src}"}[mn]
            dst = {"cdqe": "rax", "cwde": "eax", "cbw": "ax"}[mn]
            body.append(f"  {dst} = {expr};{suffix}")
            _track_set(track, dst, expr)
            last_assign = dst
            continue

        if mn in ("cqo", "cdq"):
            dst, src = ("rdx", "rax") if mn == "cqo" else ("edx", "eax")
            expr = f"({src} < 0) ? -1 : 0"
            body.append(f"  {dst} = {expr};{suffix}")
            _track_set(track, dst, expr)
            last_assign = dst
            continue

        if mn in _BINOP:
            if _is_stack_reg(a0):
                continue
            ops0 = _strip_prefixes(ops[0]).lower() if ops else ""
            ops1 = _strip_prefixes(ops[1]).lower() if len(ops) > 1 else ""
            if mn == "xor" and ops0 and ops0 == ops1:
                body.append(f"  {a0} = 0;{suffix}")
                _track_set(track, a0, "0")
            else:
                rhs = _rvalue(ops[1], track) if len(ops) == 2 else _rvalue(ops[2], track)
                left = _track_get(track, a0) or a0
                body.append(f"  {a0} = {left} {_BINOP[mn]} {rhs};{suffix}")
                _track_set(track, a0, f"({left} {_BINOP[mn]} {rhs})")
            last_assign = a0
            pending_cmp = None
            continue

        if mn in _SHIFT:
            if _is_stack_reg(a0):
                continue
            if len(ops) >= 2:
                rhs = _rvalue(ops[1], track)
                left = _track_get(track, a0) or a0
                body.append(f"  {a0} = {left} {_SHIFT[mn]} {rhs};{suffix}")
                _track_set(track, a0, f"({left} {_SHIFT[mn]} {rhs})")
                last_assign = a0
            pending_cmp = None
            continue

        if mn in ("inc", "dec"):
            left = _track_get(track, a0) or a0
            body.append(f"  {a0}{'++' if mn == 'inc' else '--'};{suffix}")
            _track_set(track, a0, f"({left} {'+' if mn == 'inc' else '-'} 1)")
            pending_cmp = None
            continue

        if mn in ("neg", "not"):
            sym = "-" if mn == "neg" else "~"
            left = _track_get(track, a0) or a0
            body.append(f"  {a0} = {sym}{left};{suffix}")
            _track_set(track, a0, f"{sym}{left}")
            pending_cmp = None
            continue

        if mn == "imul":
            if len(ops) == 3:
                rhs = _rvalue(ops[2], track)
                expr = f"{_rvalue(ops[1], track)} * {rhs}"
                body.append(f"  {a0} = {expr};{suffix}")
                _track_set(track, a0, f"({expr})")
            elif len(ops) == 2:
                rhs = _rvalue(ops[1], track)
                left = _track_get(track, a0) or a0
                body.append(f"  {a0} = {left} * {rhs};{suffix}")
                _track_set(track, a0, f"({left} * {rhs})")
            else:
                body.append("  /* imul：结果在 rdx:rax */")
                _track_set(track, "rax", "")
            last_assign = a0
            pending_cmp = None
            continue

        if mn in ("idiv", "div"):
            if ops:
                body.append(f"  /* {mn} {a0}：商在 rax/eax，余数在 rdx/edx */")
            _track_set(track, "rax", "")
            _track_set(track, "rdx", "")
            pending_cmp = None
            continue

        if mn.startswith("j"):
            target = _target(ops[0]) if ops else "?"
            if mn == "jmp":
                if is_func and target not in labels and not target.startswith(("loc_", "sub_")):
                    body.append(f"  return {target}();{suffix}")
                else:
                    body.append(f"  goto {target};{suffix}")
                last_assign = None
                pending_cmp = None
                continue
            cond = _cond(mn, pending_cmp)
            body.append(f"  if ({cond or '/* 标志位 */'}) goto {target};{suffix}")
            pending_cmp = None
            continue

        if mn == "call":
            raw = _strip_prefixes(ops[0]).lower() if ops else ""
            callee = None
            from_cmt = False
            if _CANON.get(raw):
                tr = track.get(_CANON[raw])
                cmt_name = _first_ident(cmt)
                if tr and _IDENT.match(tr):
                    callee = _fmt_name(tr)
                elif cmt_name:
                    callee = _fmt_name(cmt_name)
                    from_cmt = True
                else:
                    callee = tr or raw
            else:
                callee = conv(ops[0]).lstrip("*") if ops else "?"
            args = []
            regs = _ABI_REGS.get(abi) if bits == 64 else None
            if regs:
                for r in regs:
                    e = track.get(r)
                    if e is None:
                        break
                    args.append(e)
            call = f"{callee}({', '.join(args)})" if args else f"{callee}(...)"
            body.append(f"  {call};{'' if (from_cmt or _first_ident(cmt)) else suffix}")
            for r in _VOLATILE:
                track.pop(r, None)
            _track_set(track, "rax", call)
            last_assign = "rax"
            pending_cmp = None
            continue

        if mn.startswith("set") and len(mn) > 3:
            cond = _cond("j" + mn[3:], pending_cmp)
            if ops:
                body.append(f"  {a0} = ({cond or '条件'});{suffix}")
                _track_set(track, a0, "")
            pending_cmp = None
            continue

        if mn.startswith("cmov") and len(mn) > 4:
            cond = _cond("j" + mn[4:], pending_cmp)
            if len(ops) >= 2:
                body.append(f"  if ({cond or '条件'}) {a0} = {_rvalue(ops[1], track)};{suffix}")
                _track_set(track, a0, "")
            pending_cmp = None
            continue

        if mn in ("ret", "retn"):
            ret = f" {last_assign}" if last_assign in ("rax", "eax") else ""
            body.append(f"  return{ret};{suffix}")
            last_assign = None
            pending_cmp = None
            continue

        if pending_cmp:
            a = conv(pending_cmp[1][0]) if pending_cmp[1] else "?"
            b = conv(pending_cmp[1][1]) if len(pending_cmp[1]) > 1 else None
            body.append(f"  // 比较：{a}{', ' + b if b else ''}")
            pending_cmp = None

        if mn in ("syscall", "int"):
            body.append(f"  // {mn} {', '.join(ops)}".rstrip())
        elif mn.startswith("rep"):
            body.append(f"  // 批量内存操作: {mn} {', '.join(ops)}".rstrip())
        else:
            detail = ", ".join(conv(o) for o in ops)
            body.append(f"  // {mn} {detail}".rstrip() + suffix)

    if pending_cmp:
        a = conv(pending_cmp[1][0]) if pending_cmp[1] else "?"
        b = conv(pending_cmp[1][1]) if len(pending_cmp[1]) > 1 else None
        body.append(f"  // 比较：{a}{', ' + b if b else ''}")

    ret_valued = any(ln.strip().startswith(("return rax;", "return eax;")) for ln in body)
    out = ["/*",
           " * 伪 C（由反汇编启发式生成，仅供阅读；精确语义以“反编译”视图为准）",
           f" * {'函数' if is_func else '片段（未识别为函数）'} {title} @ 0x{start:x} · {len(insns)} 条指令",
           " */",
           f"{'int' if ret_valued else 'void'} {title}({', '.join(params)})",
           "{"] + body + ["}"]
    return "\n".join(out) + "\n"
