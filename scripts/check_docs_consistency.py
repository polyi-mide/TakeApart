"""Small offline documentation gate for the bilingual README pair."""

from pathlib import Path
import re
import unicodedata


ROOT = Path(__file__).resolve().parents[1]
CHECKS = {
    "README.md": ("docs/security.md", "docs/troubleshooting.md", "RKFW", "UBIFS", "CMSIS-SVD", "Commons Clause"),
    "README.en.md": ("docs/security.md", "docs/troubleshooting.md", "RKFW", "UBIFS", "CMSIS-SVD", "Commons Clause"),
}

_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+[^)]*)?\)")
_HEADING_RE = re.compile(r"^#{1,6}\s+(.+?)\s*#*\s*$")


def _slug(value):
    """Match the useful subset of GitHub's Markdown heading anchors."""
    text = unicodedata.normalize("NFKC", str(value or "")).strip().lower()
    text = re.sub(r"[`*_~]", "", text)
    text = re.sub(r"[^\w\-\u0080-\uffff ]+", "", text, flags=re.UNICODE)
    return re.sub(r"\s+", "-", text).strip("-")


def _check_local_links(name, errors):
    source = ROOT / name
    if not source.is_file():
        return
    text = source.read_text(encoding="utf-8")
    headings = {_slug(m.group(1)) for line in text.splitlines()
                if (m := _HEADING_RE.match(line))}
    for target in _LINK_RE.findall(text):
        if target.startswith(("https://", "http://", "mailto:", "data:")):
            continue
        path_text, _, anchor = target.partition("#")
        target_path = (source.parent / path_text).resolve() if path_text else source
        try:
            target_path.relative_to(ROOT.resolve())
        except ValueError:
            errors.append(f"{name}: link escapes repository: {target}")
            continue
        if not target_path.exists():
            errors.append(f"{name}: missing linked path {target}")
            continue
        if anchor and target_path.suffix.lower() == ".md":
            target_text = target_path.read_text(encoding="utf-8")
            target_headings = {_slug(m.group(1)) for line in target_text.splitlines()
                               if (m := _HEADING_RE.match(line))}
            if _slug(anchor) not in target_headings:
                errors.append(f"{name}: missing heading anchor {target}")


def main():
    errors = []
    for name, needles in CHECKS.items():
        path = ROOT / name
        if not path.is_file():
            errors.append(f"missing {name}")
            continue
        text = path.read_text(encoding="utf-8")
        for needle in needles:
            if needle not in text:
                errors.append(f"{name}: missing {needle}")
    for name in ("LICENSE", "THIRD-PARTY-NOTICES.md", "docs/security.md", "docs/troubleshooting.md", "docs/roadmap.en.md"):
        if not (ROOT / name).is_file():
            errors.append(f"missing {name}")
    security = ROOT / "docs" / "security.md"
    if security.is_file():
        security_text = security.read_text(encoding="utf-8")
        for needle in ("一次性本地 llama.cpp CLI", "API 请求", "单任务门控",
                       "one-shot local llama.cpp CLI", "API requests",
                       "single-task gate"):
            if needle not in security_text:
                errors.append(f"docs/security.md: missing current policy marker {needle}")
    for name in ("README.md", "README.en.md"):
        _check_local_links(name, errors)
    if errors:
        raise SystemExit("\n".join(errors))
    print("DOCS CONSISTENCY: PASS")


if __name__ == "__main__":
    main()
