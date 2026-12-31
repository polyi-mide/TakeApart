"""Regression for the server's two hwmap slots and explicit SVD/DT pairing."""

from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def main():
    from takeapart import server

    with tempfile.TemporaryDirectory(prefix="ta_hwmap_slots_") as td:
        root = Path(td)
        svd = root / "STM32F072x.svd"
        svd.write_text("""<?xml version="1.0"?>
<device><name>STM32F072x</name><description>STM32F072x</description>
  <peripherals><peripheral><name>GPIOA</name><baseAddress>0x48000000</baseAddress>
    <registers><register><name>MODER</name><addressOffset>0</addressOffset><size>32</size></register></registers>
  </peripheral></peripherals>
</device>""", encoding="utf-8")
        dts = root / "stm32f072.dtsi"
        dts.write_text("""/dts-v1/;
/ { #address-cells = <1>; #size-cells = <1>;
  compatible = \"st,stm32f072\";
  soc { gpioa: gpio@48000000 { compatible = \"st,stm32-gpio\"; reg = <0x48000000 0x400>; status = \"okay\"; }; };
};
""", encoding="utf-8")
        try:
            server._hwmap_load_and_apply(str(svd), apply_static=False)
            first = server._hwmap_snapshot()
            assert first["hwmap_slots"]["svd"]["kind"] == "svd", first
            assert first["hwmap_slots"]["dt"] is None, first

            server._hwmap_load_and_apply(str(dts), apply_static=False)
            state = server._hwmap_snapshot()
            pair = state["svd_dt"]
            assert state["hwmap_slots"]["svd"]["kind"] == "svd", state
            assert state["hwmap_slots"]["dt"]["kind"] == "dts", state
            assert pair["matched"] == 1 and pair["chip_status"] == "match", pair

            explicit = server.hwmap_correlate(server.HwMapCorrelateReq())
            assert explicit["matched"] == 1 and explicit["chip_status"] == "match", explicit
        finally:
            server.hwmap_close()
    print("HWMAP SLOTS SMOKE: PASS")


if __name__ == "__main__":
    main()
