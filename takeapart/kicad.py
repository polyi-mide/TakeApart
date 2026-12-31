"""Offline KiCad 6–8 schematic and board readers. No external file resolution."""
import math
import re

from . import hardware as hw


_TOKEN = re.compile(r'\s+|;[^\n]*|[()]|"(?:[^"\\]|\\.)*"|[^\s()";]+')
_ESC = {'n': '\n', 'r': '\r', 't': '\t', '"': '"', '\\': '\\'}


def _tree(raw):
    text = raw.decode("utf-8-sig")
    stack = [[]]
    pos = 0
    for i, match in enumerate(_TOKEN.finditer(text)):
        if i > 4_000_000 or len(stack) > 96:
            raise ValueError("KiCad 文件过于复杂")
        if match.start() != pos:
            raise ValueError("KiCad 字符串未闭合")
        pos = match.end()
        token = match[0]
        if token == "(":
            child = []
            stack[-1].append(child)
            stack.append(child)
        elif token == ")":
            if len(stack) == 1:
                raise ValueError("KiCad 多余的右括号")
            stack.pop()
        elif not token.isspace() and token[0] != ";":
            if token.startswith('"'):
                token = re.sub(r'\\(.)', lambda m: _ESC.get(m[1], m[0]), token[1:-1])
            stack[-1].append(token)
    if pos != len(text) or len(stack) != 1 or len(stack[0]) != 1:
        raise ValueError("KiCad 文件不完整")
    return stack[0][0]


def _children(node, key):
    return (v for v in node if isinstance(v, list) and v and v[0] == key)


def _one(node, key):
    return next(_children(node, key), [])


def _str(node, index=1, default=""):
    if index >= len(node) or not isinstance(node[index], str):
        return default
    return re.sub(r'[\x00-\x1f]', ' ', node[index][:256])


def _val(node, key, default=""):
    return _str(_one(node, key), default=default)


def _num(node, index=1, default=0):
    value = float(_str(node, index, str(default)))
    if not math.isfinite(value) or abs(value) > 100000:
        raise ValueError("KiCad 坐标或尺寸越界")
    return value


def _xy(node):
    return _num(node), -_num(node, 2)


def _rotate(x, y, angle):
    a = math.radians(angle)
    return x * math.cos(a) - y * math.sin(a), x * math.sin(a) + y * math.cos(a)


def _properties(node):
    return {_str(p): _str(p, 2) for p in _children(node, "property")}


def _resolve_lib(libs, key):
    lib = libs.get(key, [])
    if not lib:
        return []
    parent_name = _val(lib, "extends")
    if not parent_name:
        return lib
    prefix = key.split(":", 1)[0] + ":" if ":" in key else ""
    merged = list(lib)
    seen = {key}
    cur_name = parent_name
    for _ in range(6):
        cand = libs.get(cur_name) or (libs.get(prefix + cur_name) if prefix and ":" not in cur_name else None)
        if not cand:
            break
        ckey = _str(cand)
        if ckey in seen:
            break
        seen.add(ckey)
        for sub in _children(cand, "symbol"):
            merged.append(sub)
        cur_name = _val(cand, "extends")
        if not cur_name:
            break
    return merged


def _symbol(node, lib, props):
    at = _one(node, "at")
    x, y = _xy(at)
    angle = _num(at, 3)
    mirror = _val(node, "mirror")
    unit = _val(node, "unit", "1")
    convert = _val(node, "convert", "1")
    pins = []
    body, prims = [], []

    def project(dx, dy):
        # Library Y points up. Mirroring acts on sheet axes after rotation.
        dx, dy = _rotate(dx, dy, angle)
        return x + (-dx if mirror == "y" else dx), y + (-dy if mirror == "x" else dy)

    for part in [lib, *_children(lib, "symbol")]:
        if part is not lib:
            suffix = _str(part).rsplit("_", 2)
            if len(suffix) == 3 and (suffix[1] not in ("0", unit) or suffix[2] not in ("0", convert)):
                continue
        for line in _children(part, "polyline"):
            pts = [project(_num(p), _num(p, 2)) for p in _children(_one(line, "pts"), "xy")]
            body.extend(pts)
            prims.append(dict(t="poly", pts=pts, fill=_val(_one(line, "fill"), "type") == "outline"))
        for arc in _children(part, "arc"):
            s_pt, m_pt, e_pt = _one(arc, "start"), _one(arc, "mid"), _one(arc, "end")
            if s_pt and m_pt and e_pt:
                pts = _arc(project(_num(s_pt), _num(s_pt, 2)),
                           project(_num(m_pt), _num(m_pt, 2)),
                           project(_num(e_pt), _num(e_pt, 2)))
                body.extend(pts)
                prims.append(dict(t="poly", pts=pts, fill=_val(_one(arc, "fill"), "type") == "outline"))
        for circle in _children(part, "circle"):
            center = _one(circle, "center")
            cx, cy = project(_num(center), _num(center, 2))
            r = _num(_one(circle, "radius"))
            body.extend([(cx-r, cy-r), (cx+r, cy+r)])
            prims.append(dict(t="ellipse", x=cx, y=cy, rx=r, ry=r))
        for rect in _children(part, "rectangle"):
            for key in ("start", "end"):
                pt = _one(rect, key)
                body.append(project(_num(pt), _num(pt, 2)))
            (x1, y1), (x2, y2) = body[-2:]
            prims.append(dict(t="rect", x1=x1, y1=y1, x2=x2, y2=y2))
        for pin in _children(part, "pin"):
            pt = _one(pin, "at")
            px, py = _num(pt), _num(pt, 2)
            dx, dy = _rotate(_num(_one(pin, "length")), 0, _num(pt, 3))
            ex, ey = project(px, py)
            bx, by = project(px + dx, py + dy)
            body.append((bx, by))
            hidden = "hide" in pin or _val(pin, "hide") == "yes"
            pins.append(dict(number=_val(pin, "number"), name=_val(pin, "name"),
                             implicit_power=hidden and _str(pin) == "power_in",
                             x=bx, y=by, x2=ex, y2=ey))
    bounds = hw._bbox([body, [(x - .6, y - .6), (x + .6, y + .6)]])
    comp = dict(designator=props.get("Reference", "?"), comment=props.get("Value", ""),
                pattern=props.get("Footprint") or _val(node, "lib_id"), x=x, y=y,
                rotation=angle, prims=prims, pins=pins, **bounds)
    for prop in _children(node, "property"):
        key = {"Reference": "label", "Value": "comment"}.get(_str(prop))
        if key and _one(prop, "at"):
            comp[key + "_x"], comp[key + "_y"] = _xy(_one(prop, "at"))
    return comp


def _page(root, name, instance, legacy):
    libs = {_str(s): s for s in _children(_one(root, "lib_symbols"), "symbol")}
    comps, power, labels, wires, texts, warnings = [], [], [], [], [], []
    missing = set()
    for sym in _children(root, "symbol"):
        key = _val(sym, "lib_name") or _val(sym, "lib_id")
        lib = _resolve_lib(libs, key)
        props = _properties(sym)
        # KiCad 6 uses a root instance table, 7/8 store overrides on each symbol.
        path = "/" + "/".join(instance.split("/")[2:] + [_val(sym, "uuid")])
        override = legacy.get(path)
        fallback_override = None
        for project in _children(_one(sym, "instances"), "project"):
            for record in _children(project, "path"):
                if len(record) > 1 and isinstance(record[1], str):
                    if record[1] == instance:
                        override = record
                    elif fallback_override is None and (record[1].endswith(instance) or props.get("Reference", "?").endswith("?")):
                        fallback_override = record
        if not override and props.get("Reference", "?").endswith("?"):
            override = fallback_override
        if override:
            props["Reference"] = _val(override, "reference", props.get("Reference", "?"))
            if _one(override, "unit"):
                sym = [v for v in sym if not isinstance(v, list) or v[:1] != ["unit"]] + [_one(override, "unit")]
        if not lib:
            missing.add(key)
        if props.get("Reference", "").startswith("#FLG") or key == "power:PWR_FLAG":
            continue
        if _one(lib, "power") or props.get("Reference", "").startswith("#PWR"):
            x, y = _xy(_one(sym, "at"))
            power.append(dict(name=props.get("Value") or key.split(":")[-1], x=x, y=y))
        else:
            comp = _symbol(sym, lib, props)
            comps.append(comp)
            for pin in comp["pins"]:
                if pin.pop("implicit_power") and pin["name"] not in ("", "~"):
                    power.append(dict(name=pin["name"], x=pin["x2"], y=pin["y2"]))
    if missing:
        warnings.append("缺少 %d 个内嵌符号定义，相关引脚无法解析" % len(missing))
    for wire in _children(root, "wire"):
        pts = [_xy(p) for p in _children(_one(wire, "pts"), "xy")]
        if len(pts) >= 2:
            wires.append(dict(points=pts))
    for kind in ("label", "global_label", "hierarchical_label"):
        for node in _children(root, kind):
            x, y = _xy(_one(node, "at"))
            labels.append(dict(name=_str(node).replace("{slash}", "/"), x=x, y=y, kind=kind))
    for node in _children(root, "text"):
        x, y = _xy(_one(node, "at"))
        texts.append(dict(text=_str(node), x=x, y=y))

    def positions(key):
        return [_xy(_one(n, "at")) for n in _children(root, key)]

    sheet = dict(name=name, components=comps, wires=wires, netlabels=labels, power=power,
                 junctions=positions("junction"), no_erc=positions("no_connect"),
                 text_values=[t["text"] for t in texts])
    sheet.update(labels=labels + power, texts=texts, offsheet=[], signal_harnesses=[])
    return sheet, warnings


def _schematic(root, path, size):
    from .kicad_sheets import collect
    sheets, warnings, bus_count = collect(root, path, size)
    sheet = sheets[0]
    name = path.name
    nl = hw.build_sch_netlist(sheets, case_sensitive=True, annotate=True)
    for net in nl["nets"]:
        net["aliases"] = [a for a in net["aliases"] if not a.startswith("\x00")]
    for page in sheets:
        for field in ("sheet_symbols", "netlabels", "power", "offsheet", "junctions", "no_erc"):
            page.pop(field, None)
    comps = [c for page in sheets for c in page["components"]]
    wires, texts = sheet["wires"], sheet["texts"]
    nets = hw._nets_from_netlist(nl)
    visible = sheet["labels"]
    box = hw._sch_bbox(sheet["components"], wires + sheet["signal_harnesses"], visible + [dict(name=t["text"], **t) for t in texts])
    paper = _val(root, "paper", "A4")
    width, height = {"A0": (1189, 841), "A1": (841, 594), "A2": (594, 420),
                     "A3": (420, 297), "A5": (210, 148)}.get(paper, (297, 210))
    svg = hw._render_sch(width, height, sheet["components"], wires, visible, texts, {}, box,
                         signal_harnesses=sheet["signal_harnesses"])
    stats = dict(components=len(comps), wires=len(wires), labels=len(visible), nets=len(nets),
                 pins=nl["stats"]["pins"], texts=len(texts))
    pcb_files = []
    from .hw_import import MAX_BOARD
    sibling_pcb = path.with_suffix(".kicad_pcb")
    try:
        if sibling_pcb.is_file() and 0 < sibling_pcb.stat().st_size <= MAX_BOARD:
            pcb_files.append(dict(name=sibling_pcb.name, path=str(sibling_pcb),
                                  size=sibling_pcb.stat().st_size))
        elif sibling_pcb.is_file():
            warnings.append("跳过同名 PCB：文件为空或超过 128 MiB")
    except OSError as exc:
        warnings.append("无法读取同名 PCB：" + str(exc))
    is_proj = len(sheets) > 1 or bool(pcb_files)
    stats.update(sheets=len(sheets), buses=bus_count, pcbs=len(pcb_files),
                 wires=sum(len(s["wires"]) for s in sheets),
                 labels=sum(len(s["labels"]) for s in sheets), texts=sum(len(s["texts"]) for s in sheets))
    return dict(kind="project" if is_proj else "sch",
                summary=dict(type="PROJECT" if is_proj else "SCH", sheet="KiCad " + paper,
                             file=name, **stats),
                _sheets=sheets if is_proj else [], pcb_files=pcb_files,
                documents=[dict(name=s["name"]) for s in sheets] + [dict(name=pf["name"]) for pf in pcb_files],
                components=comps, nets=nets, sch_netlist=nl, sch_texts=hw._sch_audit_texts(sheets),
                layers=[dict(id=1, name="KiCad 原理图", kind="overlay", color="#8fd3a6")],
                outline=box, extents=box, stats=stats, warnings=warnings + nl["warnings"]), svg


_LAYERS = {"F.Cu": 1, "B.Cu": 32, "F.SilkS": 33, "B.SilkS": 34,
           "Edge.Cuts": 57, "*.Cu": 74, **{"In%d.Cu" % i: i + 1 for i in range(1, 31)}}


def _arc(a, b, c, steps=32):
    # Three points determine both the center and which sweep to take.
    x, y = a
    u, v = b[0] - x, b[1] - y
    s, t = c[0] - x, c[1] - y
    det = 2 * (u * t - v * s)
    if abs(det) < 1e-8:
        return [a, b, c]
    p, q = u*u + v*v, s*s + t*t
    cx, cy = x + (p*t - q*v)/det, y + (q*u - p*s)/det
    radius = math.hypot(x - cx, y - cy)
    start = math.atan2(y - cy, x - cx)
    end = math.atan2(c[1] - cy, c[0] - cx)
    sweep = (end - start) % math.copysign(math.tau, det)
    return [(cx + radius * math.cos(start + sweep*i/steps),
             cy + radius * math.sin(start + sweep*i/steps)) for i in range(steps+1)]


def _board(root, arc_steps=32):
    names = {_str(n): _str(n, 2) for n in _children(root, "net")}
    nets = {n: [] for n in names.values() if n}
    comps, pads, tracks, vias, polygons, edges, points = [], [], [], [], [], [], []
    graphics, texts = [], []
    used = {33}

    def net(node):
        item = _one(node, "net")
        key = _str(item)
        # Recent boards store the quoted name directly, older files use numeric IDs.
        name = _str(item, 2) or names.get(key, "" if names else key)
        if name:
            nets.setdefault(name, [])
        return name

    for fp in _children(root, "footprint"):
        props = _properties(fp)
        at = _one(fp, "at")
        x, y = _xy(at)
        rotation = _num(at, 3)
        for text in _children(fp, "fp_text"):
            tkind = _str(text).title()
            tval = _str(text, 2)
            props.setdefault(tkind, tval)
            tlid = _LAYERS.get(_val(text, "layer"))
            if tlid and tval and "hide" not in text and _val(text, "hide") != "yes" and len(texts) < 4000:
                dx_t, dy_t = _rotate(*_xy(_one(text, "at")), rotation)
                used.add(tlid)
                texts.append(dict(text=tval, x=x + dx_t, y=y + dy_t, layer=tlid, height=1.0))
        index = len(comps)
        des = props.get("Reference") or "?%d" % (index + 1)
        comp = dict(index=index, designator=des, comment=props.get("Value", ""),
                    pattern=_str(fp), layer=_val(fp, "layer"), x=x, y=y, rotation=rotation, pins=[])
        comps.append(comp)
        points.append((x, y))
        for fp_kind in ("fp_line", "fp_rect", "fp_arc", "fp_circle", "fp_poly"):
            for item in _children(fp, fp_kind):
                lid = _LAYERS.get(_val(item, "layer"))
                if lid is None:
                    continue
                used.add(lid)
                def _fp_pt(pt_node):
                    dx_f, dy_f = _rotate(*_xy(pt_node), rotation)
                    return x + dx_f, y + dy_f
                a, b = (_fp_pt(_one(item, key)) for key in ("start", "end"))
                pts = [a, b]
                if fp_kind == "fp_arc":
                    pts = _arc(a, _fp_pt(_one(item, "mid")), b)
                elif fp_kind == "fp_rect":
                    pts = [a, (b[0], a[1]), b, (a[0], b[1]), a]
                elif fp_kind == "fp_circle":
                    cx, cy = _fp_pt(_one(item, "center"))
                    r = math.dist((cx, cy), b)
                    pts = [(cx+r*math.cos(i*math.pi/24), cy+r*math.sin(i*math.pi/24)) for i in range(49)]
                elif fp_kind == "fp_poly":
                    pts = [_fp_pt(p) for p in _children(_one(item, "pts"), "xy")]
                    pts += pts[:1]
                width = _num(_one(item, "width") or _one(_one(item, "stroke"), "width"), default=.12)
                points.extend(pts)
                if lid == 57:
                    edges.extend(pts)
                for (px1, py1), (px2, py2) in zip(pts, pts[1:]):
                    graphics.append(dict(x1=px1, y1=py1, x2=px2, y2=py2, layer=lid, net_name="", width=width))
        for pad in _children(fp, "pad"):
            loc, size = _one(pad, "at"), _one(pad, "size")
            dx, dy = _rotate(*_xy(loc), rotation)
            px, py = x + dx, y + dy
            lid = _LAYERS.get(_val(pad, "layers"), 74)
            used.add(lid)
            number, name, func = _str(pad), net(pad), _val(pad, "pinfunction")
            drill = _one(pad, "drill")
            w, h = _num(size), _num(size, 2)
            points.extend([(px-w/2, py-h/2), (px+w/2, py+h/2)])
            pads.append(dict(kicad_pad=True, component=index, name=number, net_name=name,
                             x=px, y=py, layer=lid, w=w, h=h, rotation=_num(loc, 3),
                             hole=_num(drill, 2 if _str(drill) == "oval" else 1),
                             shape={"circle": 1, "oval": 1, "roundrect": 9}.get(_str(pad, 3), 2)))
            comp["pins"].append(dict(number=number, name=func or name, net_name=name, x=px, y=py))
            if name:
                nets[name].append(dict(designator=des, pin=number, name=func, sheet="PCB"))

    for kind in ("segment", "arc", "gr_line", "gr_rect", "gr_arc", "gr_circle", "gr_poly"):
        for item in _children(root, kind):
            lid = _LAYERS.get(_val(item, "layer"))
            if lid is None:
                continue
            used.add(lid)
            a, b = (_xy(_one(item, key)) for key in ("start", "end"))
            pts = [a, b]
            if kind.endswith("arc"):
                pts = _arc(a, _xy(_one(item, "mid")), b, arc_steps)
            elif kind == "gr_rect":
                pts = [a, (b[0], a[1]), b, (a[0], b[1]), a]
            elif kind == "gr_circle":
                cx, cy = _xy(_one(item, "center"))
                r = math.dist((cx, cy), b)
                pts = [(cx+r*math.cos(i*math.pi/32), cy+r*math.sin(i*math.pi/32)) for i in range(65)]
            elif kind == "gr_poly":
                pts = [_xy(p) for p in _children(_one(item, "pts"), "xy")]
                pts += pts[:1]
            width = _num(_one(item, "width") or _one(_one(item, "stroke"), "width"), default=.1)
            points.extend(pts)
            if lid == 57:
                edges.extend(pts)
            name = net(item)
            for (x, y), (xx, yy) in zip(pts, pts[1:]):
                target = graphics if kind.startswith("gr_") else tracks
                target.append(dict(x1=x, y1=y, x2=xx, y2=yy, layer=lid, net_name=name, width=width))
    for gtext in _children(root, "gr_text"):
        lid = _LAYERS.get(_val(gtext, "layer"))
        tval = _str(gtext)
        if lid and tval and "hide" not in gtext and _val(gtext, "hide") != "yes" and len(texts) < 4000:
            gx, gy = _xy(_one(gtext, "at"))
            used.add(lid)
            points.append((gx, gy))
            texts.append(dict(text=tval, x=gx, y=gy, layer=lid, height=1.2))
    for via in _children(root, "via"):
        x, y = _xy(_one(via, "at"))
        points.append((x, y))
        used.add(74)
        vias.append(dict(x=x, y=y, layer=74, hole=_num(_one(via, "drill")),
                         diameter=_num(_one(via, "size")), net_name=net(via)))
    for zone in _children(root, "zone"):
        for poly in _children(zone, "filled_polygon"):
            lid = _LAYERS.get(_val(poly, "layer") or _val(zone, "layer"))
            if lid:
                used.add(lid)
                pts = [_xy(p) for p in _children(_one(poly, "pts"), "xy")]
                points.extend(pts)
                polygons.append(dict(points=pts, layer=lid, net_name=net(zone), solid=True))

    if not points:
        raise ValueError("未找到可显示的 KiCad 板图数据")
    box = hw._bbox([points])
    board = hw._bbox([edges]) or box
    size = "%.2f × %.2f mm" % (board["x2"]-board["x1"], board["y2"]-board["y1"])
    layers = [dict(id=i, name=n, kind=hw._layer_kind(i), color=hw._layer_color(i), visible=True)
              for n, i in _LAYERS.items() if i in used]
    connections = [dict(name=n, aliases=[n], pins=p, pin_total=len(p), sheets=["PCB"],
                        power=False, power_names=[], no_erc=False) for n, p in nets.items()]
    nl = dict(nets=connections, sheets=["PCB"], warnings=[],
              stats=dict(sheets=1, nets=len(nets), pins=sum(map(len, nets.values()))))
    model = dict(kind="pcb", components=comps, layers=layers, pads=pads, tracks=tracks,
                 vias=vias, polygons=polygons, arcs=[], texts=texts, regions=[], fills=[],
                 nets=hw._nets_from_netlist(nl), sch_netlist=nl, extents=box, outline=edges,
                 warnings=["KiCad 简化板图，网络来自焊盘分配，未验证实际布线连通性"])
    model["stats"] = {k: len(model[k]) for k in ("components", "layers", "pads", "tracks",
                                                "vias", "polygons", "nets", "arcs", "texts", "regions", "fills")}
    model["summary"] = dict(type="PCB", board=size, size=size, components=len(comps), nets=len(nets))
    if pads and not nets:
        model["warnings"].append("未找到焊盘网络分配，无法确认引脚连接")
    # Draw outline/silkscreen strokes without reporting them as routed copper.
    model["graphics"] = graphics
    return model, hw._render_pcb(dict(model, tracks=tracks + graphics))


def large_board(stream, limit):
    """Parse one top-level expression at a time, omitting cached copper fills."""
    import mmap
    import os
    if os.fstat(stream.fileno()).st_size > limit:
        raise ValueError("KiCad PCB 超过 128 MiB")
    tokens = re.compile(rb';[^\n]*|[()]|"(?:[^"\\]|\\.)*"|"')
    root = ["kicad_pcb"]
    with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
        header = re.match(rb'(?:\xef\xbb\xbf)?\s*\(kicad_pcb\b', data)
        if not header:
            raise ValueError("KiCad PCB 文件头错误")
        depth, kept = 1, 0
        for m in tokens.finditer(data, header.end()):
            if m[0] == b"(":
                if depth == 1:
                    start = m.start()
                    chunks, mark = [], start
                elif depth == 2:
                    sub = m.start()
                depth += 1
                if depth > 96:
                    raise ValueError("KiCad 嵌套过深")
            elif m[0] == b")":
                depth -= 1
                if depth == 2 and re.match(rb'\(\s*(fp_line|render_cache|model|embedded_files)\b', data[sub:sub+64]):
                    chunks.append(data[mark:sub])
                    mark = m.end()
                if depth == 1:
                    if re.match(rb'\(\s*(zone|generated|setup|embedded_files)\b', data[start:start+64]):
                        continue
                    chunks.append(data[mark:m.end()])
                    kept += sum(map(len, chunks))
                    if kept > 48 << 20 or len(root) > 100000:
                        raise ValueError("PCB 有效图元超过解析上限")
                    root.append(_tree(b"".join(chunks)))
                if depth == 0:
                    if data[m.end():].strip():
                        raise ValueError("KiCad 结尾异常")
                    break
            elif m[0] == b'"':
                raise ValueError("KiCad 字符串未闭合")
        if depth:
            raise ValueError("KiCad 文件不完整")
    model, svg = _board(root, arc_steps=12)
    model["warnings"].append("大型 PCB 简化视图，省略铺铜、封装线条和生成器缓存")
    return model, svg


def parse(raw, path):
    root = _tree(raw)
    if not isinstance(root, list) or not root or root[0] != path.suffix[1:].lower():
        raise ValueError("KiCad 文件头与扩展名不符")
    return _board(root) if root[0] == "kicad_pcb" else _schematic(root, path, len(raw))
