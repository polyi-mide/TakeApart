"""Offline regression tests for the bounded reverse-core graph builder."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart.reverse_core import build_function_dossiers, parse_address, stable_function_id
from takeapart.ghidra_worker import Worker


def main():
    worker = object.__new__(Worker)
    try:
        worker._pick_language("", True)
    except RuntimeError as exc:
        assert "无法自动识别" in str(exc)
    else:
        raise AssertionError("raw firmware silently defaulted to x86")
    assert worker._pick_language("XTENSA", True).startswith("Xtensa:")
    assert worker._pick_language("AVR", True).startswith("avr8:")
    try:
        worker._pick_language("PIC", True)
    except RuntimeError as exc:
        assert "暂不支持" in str(exc)
    else:
        raise AssertionError("unsupported raw architecture silently fell back")
    assert worker._pick_language("aarch64", True).startswith("AARCH64:")
    assert parse_address("0x10") == 16
    assert parse_address("16") == 16
    assert parse_address("-1") is None
    assert parse_address(True) is None
    class HostileValue:
        def __str__(self):
            raise RuntimeError("bad scalar")

    assert parse_address(HostileValue()) is None
    hostile_graph = build_function_dossiers(
        [{"ea": HostileValue(), "name": HostileValue()}], (), source=HostileValue())
    assert hostile_graph["stats"]["functions"] == 0, hostile_graph
    class HostileEquality:
        def __eq__(self, _other):
            raise RuntimeError("bad equality")

    hostile_equality = build_function_dossiers(
        [{"ea": HostileEquality(), "name": HostileEquality()}], (), source="safe")
    assert hostile_equality["stats"]["functions"] == 1, hostile_equality
    class BrokenMapping(dict):
        def __contains__(self, key):
            raise RuntimeError("bad mapping")

    broken_mapping = build_function_dossiers([BrokenMapping()], (), source="safe")
    assert broken_mapping["stats"]["functions"] == 0, broken_mapping

    class BrokenGetMapping(dict):
        def get(self, *_args, **_kwargs):
            raise RuntimeError("bad get")

        def __getitem__(self, _key):
            raise RuntimeError("bad item")

    broken_relation = build_function_dossiers(
        [{"ea": 0x100, "name": "caller"}], [BrokenGetMapping()], source="safe")
    assert broken_relation["stats"]["edges"] == 0, broken_relation
    assert stable_function_id("C:\\bin\\a.elf", "0x100", "main") == stable_function_id(
        "c:/BIN/a.elf", 256, "main")
    assert stable_function_id("C:\\bin\\a.elf", 0x100, "old_name") == stable_function_id(
        "C:\\bin\\a.elf", 0x100, "renamed")

    functions = [
        {"ea": 0x1000, "name": "main", "start": 0x1000, "end": 0x101f},
        {"ea": 0x1100, "name": "uart_putc", "size": 16},
        {"ea": 0x1200, "name": "leaf"},
        # Duplicate entry points must not duplicate dossiers.
        {"ea": "0x1100", "name": "uart_putc"},
    ]
    relations = [
        {"caller": 0x1000, "callee": 0x1100, "ref": 0x1008},
        {
            "func": {"ea": 0x1100, "name": "uart_putc"},
            "callees": [{"ea": 0x1200, "name": "leaf", "ref": 0x110c,
                         "confidence": 0.41}],
        },
        # Providers and exported fixtures may use scalar caller/callee values
        # in the func_rel envelope.  They must remain graph edges rather than
        # being silently discarded.
        {"func": {"ea": 0x1200, "name": "leaf"},
         "callers": [0x1000], "callees": ["puts_scalar"]},
        {"source": "main", "target": "uart_putc", "kind": "name_call"},
        # Unknown targets are represented as bounded external nodes.
        {"caller": {"ea": 0x1200}, "callee": {"name": "puts"}, "kind": "call"},
    ]
    graph = build_function_dossiers(functions, relations, source="C:\\bin\\a.elf")
    assert graph["stats"]["functions"] == 3
    assert graph["stats"]["edges"] == 6
    assert graph["stats"]["external_nodes"] == 2
    assert graph["coverage"]["status"] == "unknown"
    assert graph["coverage"]["discovery"] == "unknown"
    assert any(node["name"] == "main" and node["role"] == "root" for node in graph["nodes"])
    assert any(node["name"] == "leaf" and node["role"] == "internal" for node in graph["nodes"])
    assert any(node["name"] == "puts" and node["external"] for node in graph["nodes"])
    assert any(node["name"] == "puts_scalar" and node["external"] for node in graph["nodes"])
    assert all(edge["source"].startswith("fn-") and edge["target"].startswith("fn-")
               for edge in graph["edges"])
    assert any(edge["evidence"] for edge in graph["edges"])
    leaf_id = next(node["evidence_id"] for node in graph["nodes"] if node["name"] == "leaf")
    uart_id = next(node["evidence_id"] for node in graph["nodes"] if node["name"] == "uart_putc")
    assert any(edge["source"] == uart_id and edge["target"] == leaf_id
               and edge["confidence"] == 0.41 for edge in graph["edges"])

    # Providers may serialize a one-neighbor func_rel endpoint as a scalar.
    # It must remain a bounded graph edge instead of being silently discarded.
    scalar_relation = build_function_dossiers(
        [{"ea": 0x2000, "name": "caller"}, {"ea": 0x2100, "name": "callee"}],
        [{"func": {"ea": 0x2000, "name": "caller"},
          "callees": "callee"}],
        source="scalar-rel.bin",
    )
    assert scalar_relation["stats"]["edges"] == 1, scalar_relation

    # Generator input and hard caps must not be materialised without bounds.
    huge = ({"ea": i, "name": f"f{i}"} for i in range(10_000))
    bounded = build_function_dossiers(huge, (), max_functions=32)
    assert bounded["stats"]["functions"] == 32
    assert bounded["truncated"] is True
    fallback_caps = build_function_dossiers(functions, (), max_functions="bad", max_edges=None)
    assert fallback_caps["stats"]["functions"] == 3
    class FailingRows:
        def __iter__(self):
            yield {"ea": 0x3000, "name": "safe"}
            raise RuntimeError("provider disconnected")

    failing_provider = build_function_dossiers(FailingRows(), (), max_functions=8)
    assert failing_provider["stats"]["functions"] == 1, failing_provider
    assert failing_provider["truncated"] is True, failing_provider
    class BrokenRows:
        def __iter__(self):
            raise ValueError("provider setup failed")

    broken_provider = build_function_dossiers(BrokenRows(), (), max_functions=8)
    assert broken_provider["stats"]["functions"] == 0, broken_provider

    covered = build_function_dossiers(
        functions,
        [{"coverage": {"status": "partial", "limited_directions": ["callees"],
                        "limitations": ["provider timeout"]},
          "caller": {"ea": 0x1000}, "callee": {"ea": 0x1100}}],
        source="C:\\bin\\covered.elf")
    assert covered["coverage"]["status"] == "partial"
    assert covered["coverage"]["discovery"] == "unknown"
    assert covered["coverage"]["limited_directions"] == ["callees"]

    # Reordering input cannot change IDs, edge set, or dossier roles.
    reordered = build_function_dossiers(list(reversed(functions)), list(reversed(relations)),
                                        source="C:\\bin\\a.elf")
    assert [x["evidence_id"] for x in graph["nodes"]] == [x["evidence_id"] for x in reordered["nodes"]]
    assert graph["edges"] == reordered["edges"]

    wrapped = build_function_dossiers({"functions": functions}, {"relations": relations},
                                      source="C:\\bin\\a.elf")
    assert wrapped["stats"] == graph["stats"]

    # Non-finite confidence must be downgraded to the conservative default,
    # never promoted to a false 1.0 edge.
    nonfinite = build_function_dossiers(
        [{"ea": 1, "name": "a"}, {"ea": 2, "name": "b"}],
        [{"caller": 1, "callee": 2, "confidence": "nan"}],
        source="nan-confidence.bin",
    )
    assert nonfinite["edges"][0]["confidence"] == 0.9, nonfinite
    print("REVERSE CORE SMOKE: PASS")


if __name__ == "__main__":
    main()

