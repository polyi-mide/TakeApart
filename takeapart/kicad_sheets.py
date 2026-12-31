"""KiCad sheet instances, scoped ports and vector/group bus labels."""
from pathlib import Path
import re

from . import hardware as hw
from .kicad import _children, _one, _val, _str, _xy, _tree, _page, _properties

_VECTOR = re.compile(r"(.+)\[(\d{1,6})\.\.(\d{1,6})\]")


def _members(name, aliases, depth=0):
    if depth > 8:
        raise ValueError("总线别名循环或嵌套过深")
    match = _VECTOR.fullmatch(name)
    if match:
        a, b = sorted(map(int, match.groups()[1:]))
        if b - a >= 1024:
            raise ValueError("总线宽度超过 1024")
        return [match[1] + str(i) for i in range(a, b+1)]
    if "{" not in name or not name.endswith("}"):
        return []
    prefix, _, group = name[:-1].partition("{")
    result = []
    for part in group.split():
        if part in aliases:
            part = "{" + " ".join(aliases[part]) + "}"
        for signal in _members(part, aliases, depth+1) or [part]:
            result.append((prefix + "." if prefix else "") + signal)
            if len(result) > 1024:
                raise ValueError("总线组过大")
    return result


def _bus_graph(root, page):
    # Bus segments are a distinct graph. Never short the wires on their entries.
    uf = hw._UF()
    segs = []
    for bus in _children(root, "bus"):
        pts = [_xy(p) for p in _children(_one(bus, "pts"), "xy")]
        if len(pts) < 2:
            continue
        page["signal_harnesses"].append(dict(points=pts))
        for a, b in zip(pts, pts[1:]):
            key = hw._pkey(*a)
            uf.union(key, hw._pkey(*b))
            segs.append((*a, *b, key))
    grid = hw._SegGrid(segs)
    def attach(x, y):
        key = hw._pkey(x, y)
        for near in grid.near(x, y):
            uf.union(near, key)
        return uf.find(key)
    for x, y, u, v, _ in segs:
        attach(x, y)
        attach(u, v)
    for x, y in page["junctions"]:
        attach(x, y)
    for entry in _children(root, "bus_entry"):
        x, y = _xy(_one(entry, "at"))
        u, v = _xy(_one(entry, "size"))
        page["signal_harnesses"].append(dict(points=[(x, y), (x+u, y+v)]))
    return attach


def _scope(root, page, children, index, warnings, aliases):
    attach = _bus_graph(root, page)
    bus_names = {}
    labels = page["netlabels"]
    page["netlabels"] = []
    ports = {}
    count = 0

    def member_point(signal):
        # Synthetic local label anchors are outside all permitted source coordinates.
        nonlocal count
        count += 1
        if count > 30000:
            raise ValueError("单页总线成员过多")
        point = dict(name=signal, x=500000+count, y=500000)
        page["netlabels"].append(point)
        return point

    for label in labels:
        name = label["name"]
        members = _members(name, aliases)
        if members:
            bus_names[attach(label["x"], label["y"])] = members
            anchors = [member_point(n) for n in members]
        else:
            page["netlabels"].append(label)
            anchors = [label]
        if label["kind"] == "global_label":
            page["offsheet"].extend(anchors)
        if label["kind"] == "hierarchical_label":
            ports[name] = anchors

    for sheet, child in children:
        for pin in _children(sheet, "pin"):
            key = _str(pin).replace("{slash}", "/")
            x, y = _xy(_one(pin, "at"))
            page["labels"].append(dict(name=key, x=x, y=y))
            targets = child["ports"].get(key)
            if not targets:
                warnings.append("%s 未找到端口 %s" % (child["name"], key))
                continue
            members = _members(key, aliases)
            if members:
                bus = attach(x, y)
                local = bus_names.setdefault(bus, members)
                if len(local) != len(targets):
                    warnings.append("总线宽度不一致：" + key)
                    continue
                sources = [member_point(n) for n in local]
            else:
                sources = [dict(x=x, y=y)]
            for i, (src, dst) in enumerate(zip(sources, targets)):
                # Unique internal connector per parent/child instance and member.
                token = "\x00%d/%s/%d" % (child["index"], key, i)
                for side, point in ((page, src), (child, dst)):
                    side["offsheet"].append(dict(name=token, x=point["x"], y=point["y"]))
    page.update(index=index, ports=ports)
    return len(bus_names)


def _child_path(base, parent, filename):
    rel = Path(filename.replace("\\", "/"))
    if (rel.anchor or ":" in filename or rel.suffix.lower() != ".kicad_sch"
            or any(part.rstrip(" .") != part for part in rel.parts if part != "..")):
        raise ValueError("拒绝外部或非原理图路径")
    target = (parent / rel).resolve()
    if not target.is_relative_to(base) or not target.is_file():
        raise ValueError("子图缺失或超出工程目录")
    return target


def collect(root, path, size):
    base = path.resolve().parent
    pages, warnings = [], []
    legacy = {p[1]: p for p in _children(_one(root, "symbol_instances"), "path")
              if len(p) > 1 and isinstance(p[1], str)}
    buses = 0
    pending, aliases, conflicts = [], {}, set()

    def visit(node, source, name, instance, stack):
        nonlocal size, buses
        if len(stack) >= 16 or len(pages) >= 96:
            raise ValueError("层次原理图超过 16 层或 96 页")
        for a in _children(node, "bus_alias"):
            key = _str(a)
            signals = [v for v in _one(a, "members")[1:] if isinstance(v, str)]
            if key in aliases and aliases[key] != signals:
                if key not in conflicts:
                    warnings.append("总线别名定义冲突：" + key)
                conflicts.add(key)
            aliases[key] = signals
        page, notes = _page(node, name, instance, legacy)
        warnings.extend(notes)
        pages.append(page)
        index = len(pages)
        children = []
        for sym in _children(node, "sheet"):
            props = {k.lower().replace(" ", ""): v for k, v in _properties(sym).items()}
            filename = props.get("sheetfile", "")
            title = props.get("sheetname") or filename
            x, y = _xy(_one(sym, "at"))
            w, h = _xy(_one(sym, "size"))
            page["texts"].append(dict(x=x, y=y+1, text=title))
            page["signal_harnesses"].append(dict(points=[
                (x,y), (x+w,y), (x+w,y+h), (x,y+h), (x,y)]))
            try:
                target = _child_path(base, source.parent, filename)
                if target in stack or target == source:
                    raise ValueError("循环引用")
                with target.open("rb") as stream:
                    raw = stream.read((64 << 20)-size+1)
                size += len(raw)
                if size > 64 << 20:
                    raise RuntimeError("工程展开超过 64 MiB")
                sub = _tree(raw)
                del raw
                if not isinstance(sub, list) or sub[:1] != ["kicad_sch"]:
                    raise ValueError("子页格式错误")
            except (OSError, ValueError, RecursionError) as exc:
                warnings.append("%s：%s" % (title, exc))
                continue
            title = "%02d · %s" % (len(pages)+1, title)
            child = visit(sub, target, title, instance + "/" + _val(sym, "uuid"), stack+(source,))
            children.append((sym, child))
        # Keep just the bus geometry until all sibling aliases are known.
        geometry = [v for v in node if isinstance(v, list) and v and v[0] in ("bus", "bus_entry")]
        pending.append((geometry, page, children, index))
        return page

    visit(root, path.resolve(), path.name, "/" + _val(root, "uuid"), ())
    for key in conflicts:
        aliases.pop(key, None)
    for args in pending:
        buses += _scope(*args, warnings, aliases)
    if len(pages) > 1:
        # Disable the flat Altium fallback that merges local names across sheets.
        pages[0]["sheet_symbols"] = [dict(entries=[])]
    for page in pages:
        page.pop("ports")
        page.pop("index")
    if any("子图缺失" in w for w in warnings):
        warnings.insert(0, "请用“浏览”打开原目录的主图，单独拖入的副本不包含子页")
    return pages, warnings[:50], buses
