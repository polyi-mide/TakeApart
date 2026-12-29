"""Small offline documentation gate for the bilingual README pair."""

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CHECKS = {
    "README.md": ("docs/security.md", "docs/troubleshooting.md", "RKFW", "UBIFS", "CMSIS-SVD", "Commons Clause"),
    "README.en.md": ("docs/security.md", "docs/troubleshooting.md", "RKFW", "UBIFS", "CMSIS-SVD", "Commons Clause"),
}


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
    for name in ("LICENSE", "THIRD-PARTY-NOTICES.md", "docs/security.md", "docs/troubleshooting.md"):
        if not (ROOT / name).is_file():
            errors.append(f"missing {name}")
    if errors:
        raise SystemExit("\n".join(errors))
    print("DOCS CONSISTENCY: PASS")


if __name__ == "__main__":
    main()
