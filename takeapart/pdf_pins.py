"""Extract explicit pin tables from the PDF text layer, preserving source pages."""
import io
import math
import re

from .hardware import _esc

_NUMBER = re.compile(r"(?:[A-Z]{0,3}\d{1,5})(?:[,，/-][A-Z]{0,3}\d{1,5})*", re.I)
_SIGNAL = re.compile(r"(?=.*[A-Za-z一-鿿])[#~+/A-Za-z0-9_一-鿿·.()[\]:’'–−-]{1,100}")
_HEADER = re.compile(r"pin\s*(?:no\.?|number|#)|ball\s*(?:no\.?|number)|引脚号|管脚号|脚号|序号|编号|引脚编号|管脚编号", re.I)
_NAME = re.compile(r"(?:pin|signal|ball)\s*name|名称|引脚名|管脚名|信号名|\bname\b|\bsignal\b|功能", re.I)


def _package_rows(text):
    """Parse name-first, multi-line package headers using layout column positions."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if not re.match(r"^\s*NAME\b", line, re.I):
            continue
        header = lines[max(0, i-5):i+5]
        if not re.search(r"\bPIN\b", " ".join(header), re.I):
            continue
        if not any("DESCRIPTION" in h.upper() for h in header):
            continue
        io_column = next((h.upper().index("I/O") for h in header if "I/O" in h.upper()), None)
        rows = []
        columns = []
        for j in range(i+1, len(lines)):
            raw = lines[j]
            if len(raw) > 1024:
                continue
            cells = list(re.finditer(r"\S+(?:[ ]\S+)*", raw))
            if len(cells) == 1 and rows:
                value = cells[0][0]
                if re.fullmatch(r"[\d, ]+", value):
                    if "," in value and rows[-1][1][0].endswith(","):
                        rows[-1][1][0] += value
                    else:
                        rows[-1][2] += " [邻行数字 " + value + " 未归属，请核对]"
                elif cells[0].start() > columns[-1] + 5:
                    rows[-1][2] += " " + value
                continue
            if len(cells) < 3 or not _SIGNAL.fullmatch(cells[0][0]):
                if rows:
                    break
                continue
            nums = []
            for cell in cells[1:]:
                if (io_column and cell.start() >= io_column-3) or (columns and len(nums) == len(columns)):
                    break
                v = cell[0].replace(" ", "")
                if not (_NUMBER.fullmatch(v.rstrip(",")) or v in ("—", "–", "-")):
                    break
                nums.append(v)
            if not nums or len(nums) >= len(cells)-1:
                if rows:
                    break
                continue
            if not columns:
                columns = [(c.start()+c.end())/2 for c in cells[1:1+len(nums)]]
                titles = [[] for _ in columns]
                for h in lines[max(i-1, 0):j]:
                    for match in re.finditer(r"\S+(?:[ ]\S+)*", h):
                        title = re.sub(r"\(\d+\)", "", match[0]).strip(" ,")
                        if not title or title.upper() in ("NAME", "PIN", "I/O", "DESCRIPTION"):
                            continue
                        center = (match.start()+match.end())/2
                        k = min(range(len(columns)), key=lambda k: abs(columns[k]-center))
                        if abs(columns[k]-center) < 12:
                            titles[k].append(title.removesuffix(", or"))
            if len(nums) == len(columns):
                rows.append([cells[0][0], nums, raw[cells[len(nums)+1].start():].strip()])
        if rows:
            for signal, nums, detail in rows:
                detail = re.sub(r"\s+", " ", detail)
                for k, num in enumerate(nums):
                    if num in ("—", "–", "-"):
                        continue
                    package = ", ".join(titles[k]) or "封装列%d" % (k+1)
                    yield dict(number=num, name=signal, package=package[:160], detail=detail[:512])


def _rows(text):
    packages = list(_package_rows(text))
    if packages:
        yield from packages
        return
    reverse = None
    pending = None
    for line in text.splitlines():
        line = re.sub(r"[\x00-\x08\x0b-\x1f]", " ", line).strip(" \t|│")
        if not line or len(line) > 1024:
            continue
        if re.match(r"^Name\s+Number\s+(?:Type|Description|Function|Power)\b", line, re.I):
            reverse = True
            pending = None
            continue
        num = _HEADER.search(line) or re.search(r"\b(?:pin|ball|no\.)\s|^(?:管脚|引脚)\s", line, re.I)
        name = _NAME.search(line)
        if num and name and not _NUMBER.fullmatch(line.split()[0]):
            reverse = name.start() < num.start()
            pending = None
            continue
        if reverse:
            line = re.sub(r"^(\S+)\s+/\s+(\S+)\s+", r"\1/\2 ", line)
        fields = re.split(r"[\s|│]+", line, maxsplit=2)
        if len(fields) < 2:
            pending = None
            continue
        number, signal = fields[:2]
        if reverse:
            number, signal = signal, number
        if not _NUMBER.fullmatch(number) or not _SIGNAL.fullmatch(signal):
            pending = None
            continue
        row = dict(number=number, name=signal, detail=fields[2][:512] if len(fields) > 2 else "")
        if reverse is not None:
            yield row
        elif re.fullmatch(r"[A-Z0-9_#+~./-]+", signal) and signal.upper() not in ("PAGE", "OF"):
            # Without headings only accept runs of consecutive pin numbers.
            match = re.fullmatch(r"([A-Z]{0,3})(\d{1,5})", number)
            if match:
                prefix, index = match[1], int(match[2])
                follows = pending and pending[:2] == (prefix, index - 1)
                if follows:
                    if pending[2]:
                        yield pending[2]
                    yield row
                pending = (prefix, index, None if follows else row)


def _explicit_rows(text):
    """Physical pin tables only. Ignore peripheral mux and register tables."""
    active = False
    for line in text.splitlines():
        line = line.strip()
        if re.match(r"^Name\s+Number(?:\(s\))?\s+(?:Type|Description|Function|Power)\b", line, re.I):
            active = True
        elif re.match(r"^(?:Table\s+\d|[0-9]+\.[0-9]+\.)", line):
            active = False
        elif active and len(line) <= 1024:
            match = re.fullmatch(r"(\S+(?:\s+/\s+\S+)?)\s+(\d+(?:,\s*\d+)*)(?:\s+(.+))?", line)
            if match:
                signal = match[1].replace(" ", "")
                if _SIGNAL.fullmatch(signal):
                    for number in match[2].split(","):
                        yield dict(name=signal, number=number.strip(), detail=(match[3] or "")[:512])


def _pin_pages(reader, count):
    if count <= 500:
        return range(count)
    # Limit content decoding even when a long datasheet has many bookmarks.
    selected = set()
    try:
        stack = [iter(reader.outline)]
        for _ in range(8192):
            if not stack or len(selected) >= 80:
                break
            item = next(stack[-1], None)
            if item is None:
                stack.pop()
            elif isinstance(item, list):
                stack.append(iter(item))
            elif re.search(r"\b(?:pin|ball)\s*(?:definition|assignment|description|list|table|function|configuration|map|mapping|layout|information)s?\b|\b(?:pinout|pinouts|pinning|signal\s*description)s?\b|引脚|管脚",
                           str(item.title)[:256], re.I):
                start = reader.get_destination_page_number(item)
                if start is not None and 0 <= start < count:
                    selected.update(range(start, min(count, start + 6)))
    except (AttributeError, ValueError, KeyError, IndexError, TypeError, RecursionError):
        pass
    return sorted(selected or set(range(40)) | set(range(count - 40, count)))


def extract(raw):
    from pypdf import PdfReader

    comps, skipped, scans = [], 0, []
    with io.BytesIO(raw) as stream, PdfReader(stream) as reader:
        if reader.is_encrypted and not reader.decrypt(""):
            raise ValueError("PDF 已加密，请使用解密后的副本")
        pages = len(reader.pages)
        indices = _pin_pages(reader, pages)
        for index in indices:
            page_no, page = index + 1, reader.pages[index]
            try:
                text = page.extract_text() if pages > 500 else ""
                rows = list(_explicit_rows(text)) if text else []
                if not rows and (pages <= 500 or (_HEADER.search(text) and _NAME.search(text))):
                    text = page.extract_text(extraction_mode="layout", layout_mode_space_vertically=False)
                    rows = list(_rows(text))
                elif not rows and re.search(r"^\s*NAME\b", text, re.I | re.M) and re.search(r"\bPIN\b", text, re.I) and re.search(r"\bDESCRIPTION\b", text, re.I):
                    text = page.extract_text(extraction_mode="layout", layout_mode_space_vertically=False)
                    rows = list(_package_rows(text))
            except (ValueError, KeyError, TypeError, IndexError, ZeroDivisionError):
                try:
                    text = page.extract_text()
                    rows = list(_explicit_rows(text) if pages > 500 else _rows(text))
                except (ValueError, KeyError, TypeError, IndexError, ZeroDivisionError):
                    text, rows = "", []
            if not rows:
                if pages > 500 and text.strip():
                    continue
                # Include image scans with searchable headers/footers. Do not rasterize
                # ordinary text-only pages or empty separators in a long datasheet.
                try:
                    resources = page.get("/Resources")
                    resources = resources.get_object() if hasattr(resources, "get_object") else (resources or {})
                    objects = resources.get("/XObject") if isinstance(resources, dict) else None
                    if objects:
                        xobjs = objects.get_object() if hasattr(objects, "get_object") else objects
                        for ref in (xobjs.values() if isinstance(xobjs, dict) else ()):
                            obj = ref.get_object() if hasattr(ref, "get_object") else ref
                            if not isinstance(obj, dict):
                                continue
                            subtype = str(obj.get("/Subtype") or "")
                            w_raw = obj.get("/Width", 0)
                            w_val = int(w_raw.get_object() if hasattr(w_raw, "get_object") else (w_raw or 0))
                            if subtype == "/Image" and (
                                    len(text.strip()) < 120 or
                                    (len(text.strip()) < 500 and w_val >= 800)):
                                scans.append(page_no)
                                break
                            if subtype == "/Form" and len(text.strip()) < 60:
                                scans.append(page_no)
                                break
                    elif not text.strip() and page.get("/Contents"):
                        scans.append(page_no)
                except Exception:
                    pass
            for pin in rows:
                if len(comps) >= 4000:
                    raise ValueError("引脚表超过 4000 行，请按页拆分")
                comps.append(dict(page=page_no, designator="P%d · %s · #%d" % (
                    page_no, pin["number"], len(comps)+1), comment=pin["name"], pins=[pin]))
    warnings = ["请按 PDF 页码核对引脚，不推断电气连接"]
    if len(indices) < pages:
        warnings.append(f"长文档仅抽查目录相关页或首尾页（{len(indices)}/{pages}），请核对遗漏")
    if scans:
        from .pdf_ocr import recognize
        try:
            recognized = recognize(raw, scans)
        except (RuntimeError, OSError, TimeoutError) as exc:
            if not comps:
                raise
            warnings.append(str(exc))
            recognized = {}
        skipped += len(scans) - len(recognized)
        before = len(comps)
        for page_no, text in recognized.items():
            for pin in _rows(text):
                if len(comps) >= 4000:
                    raise ValueError("引脚表超过 4000 行，请按页拆分")
                pin["detail"] = "[OCR] " + pin["detail"]
                comps.append(dict(page=page_no, designator="P%d · %s · #%d" % (
                    page_no, pin["number"], len(comps)+1), comment=pin["name"], pins=[pin]))
        if len(comps) > before:
            warnings.append("%d 条记录由本机 OCR 识别，请重点核对数字、字母与符号" % (len(comps)-before))
            comps.sort(key=lambda c: c["page"])
    if not comps:
        raise ValueError("未识别到引脚表，请检查原页是否包含清晰的引脚号、引脚名两列")
    if any("未归属" in c["pins"][0]["detail"] for c in comps):
        warnings.append("存在跨行数字，请搜索“未归属”并核对原页")
    if skipped:
        warnings.append("%d 页文字无法解析" % skipped)
    # Keep long lists readable by laying out groups of 40 rows side by side.
    columns = math.ceil(math.sqrt(len(comps) / 40))
    width, height = columns * 720, math.ceil(len(comps) / (40 * columns)) * 920
    out = ['<svg xmlns="http://www.w3.org/2000/svg" class="hwsvg" viewBox="0 0 %d %d" '
           'font-family="monospace" font-size="14" fill="#c1e2e0">' % (width, height),
           '<g class="hwLayer" data-layer="1">']
    for i, comp in enumerate(comps):
        pin = comp["pins"][0]
        x, y = (i//40 % columns)*720 + 12, (i//40//columns)*920 + 28
        if i % 40 == 0:
            for offset, heading in zip((0, 65, 175, 410), ("页码", "引脚号", "引脚名", "其他列")):
                out.append('<text x="%d" y="%d" fill="#e8d96a">%s</text>' % (x+offset, y, heading))
        y += 22*(1+i%40)
        out.append('<g data-comp="%s">' % _esc(comp["designator"]))
        for offset, value, size in ((0, str(comp["page"]), 5), (65, pin["number"], 11),
                                    (175, pin["name"], 25), (410, pin["detail"], 19)):
            if offset == 410 and pin.get("package"):
                value = pin["package"] + " · " + value
            short = value if len(value) <= size else value[:size-1] + "…"
            out.append('<text x="%d" y="%d">%s</text>' % (x+offset, y, _esc(short)))
        out.append('</g>')
    out.append('</g></svg>')
    return dict(kind="pinout", summary=dict(type="PDF", pages=pages), stats=dict(pins=len(comps)),
                warnings=warnings, components=comps, nets=[],
                layers=[dict(id=1, name="引脚表", kind="overlay", color="#c1e2e0", used=True)]), "".join(out)
