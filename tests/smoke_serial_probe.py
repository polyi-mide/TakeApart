"""Bounded fake-serial regression tests for the read-only hardware probe."""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from takeapart import serial_probe


class FakeSerial:
    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.closed = False
        self.writes: list[bytes] = []
        self._queue = bytearray(b"root@board:~# ")

    def reset_input_buffer(self):
        # Keep the deterministic login prompt. Real pyserial clears stale data,
        # while this fixture uses the prompt as the only initial transcript.
        return None

    def reset_output_buffer(self):
        return None

    def write(self, data: bytes):
        self.writes.append(bytes(data))
        text = data.decode("utf-8", "replace")
        marker_formats = re.findall(r"printf '([^']*)\\n'", text)
        begin_match = end_match = None
        if len(marker_formats) >= 2:
            begin = bytes(marker_formats[0], "ascii").decode("unicode_escape")
            end = bytes(marker_formats[1], "ascii").decode("unicode_escape")
            begin_match = SimpleNamespace(group=lambda _n: begin)
            end_match = SimpleNamespace(group=lambda _n: end)
        if not begin_match or not end_match:
            return len(data)
        begin, end = begin_match.group(1), end_match.group(1)
        if "COMPAT=" in text:
            body = "COMPAT=rockchip,rk3588 zzu,rk3588-board\n"
        elif "MODEL=" in text:
            body = "MODEL=Rockchip Test Board\n"
        elif "uname -a" in text:
            body = "Linux test-board 6.1.84 aarch64 GNU/Linux\n"
        elif "mount |" in text:
            body = "rootfs on / type ext4 (rw,password=should-not-leak)\n"
        elif "dmesg |" in text:
            body = "boot complete token=should-not-leak\n"
        else:
            body = "fixture output\n"
        self._queue.extend(f"{begin}\n{body}{end}\n".encode())
        return len(data)

    def read(self, size: int = 1):
        if not self._queue:
            return b""
        chunk = bytes(self._queue[:size])
        del self._queue[:size]
        return chunk

    def close(self):
        self.closed = True


class LoginFakeSerial(FakeSerial):
    """Prompting fixture to exercise the one-shot username/password path."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._queue = bytearray(b"login: ")

    def write(self, data: bytes):
        text = data.decode("utf-8", "replace").strip()
        if text == "root":
            self.writes.append(bytes(data))
            self._queue.extend(b"Password: ")
            return len(data)
        if text == "test-only-pass":
            self.writes.append(bytes(data))
            self._queue.extend(b"root@board:~# ")
            return len(data)
        return super().write(data)


class PasswordOnlyFakeSerial(FakeSerial):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._queue = bytearray(b"Password: ")

    def write(self, data: bytes):
        text = data.decode("utf-8", "replace").strip()
        if text == "test-only-pass":
            self.writes.append(bytes(data))
            self._queue.extend(b"root@board:~# ")
            return len(data)
        return super().write(data)


class SerialProbeTest(unittest.TestCase):
    def setUp(self):
        self.instances: list[FakeSerial] = []

        def make_serial(**kwargs):
            serial = FakeSerial(**kwargs)
            self.instances.append(serial)
            return serial

        self.fake_module = SimpleNamespace(Serial=make_serial)
        self.patch_serial = patch.object(serial_probe, "_serial_module", return_value=self.fake_module)
        self.patch_serial.start()
        self.addCleanup(self.patch_serial.stop)

    def test_fixed_commands_are_bounded_and_close_port(self):
        result = serial_probe.probe("COM14", 1_500_000)
        self.assertTrue(result["read_only"])
        self.assertEqual(result["command_count"], 7)
        self.assertEqual(result["fields"]["arch"], "aarch64")
        self.assertIn("rockchip,rk3588", result["fields"]["compatible"])
        self.assertNotIn("should-not-leak", result["commands"]["mounts"])
        self.assertTrue(self.instances[0].closed)
        command_writes = [w.decode("utf-8", "replace") for w in self.instances[0].writes[1:]]
        self.assertEqual(len(command_writes), 7)
        self.assertTrue(all("printf '" in w and "__TA_BEGIN_" not in w and "__TA_END_" not in w
                            for w in command_writes))
        self.assertFalse(any("; id" in w or "rm " in w for w in command_writes))

    def test_optional_dmesg_is_still_bounded(self):
        result = serial_probe.probe("COM14", "1500000", include_dmesg=True)
        self.assertEqual(result["command_count"], 8)
        self.assertIn("dmesg", result["commands"])
        self.assertNotIn("should-not-leak", result["commands"]["dmesg"])

    def test_validation_happens_before_open(self):
        for bad_port in ("", "COM0", "COM 14", "C:\\secret", "/dev/tty"):
            with self.subTest(port=bad_port), self.assertRaises(serial_probe.SerialProbeError):
                serial_probe.probe(bad_port, 115200)
        with self.assertRaises(serial_probe.SerialProbeError):
            serial_probe.probe("COM14", 4_000_001)
        with self.assertRaises(serial_probe.SerialProbeError):
            serial_probe.probe("COM14", 115200, password="é" * 200)
        self.assertEqual(self.instances, [])

    def test_common_secret_shapes_are_redacted(self):
        value = serial_probe._redact('{"password":"secret", "token":"abc", PASSWORD=legacy}')
        self.assertNotIn("secret", value)
        self.assertNotIn("abc", value)
        self.assertNotIn("legacy", value)
        self.assertGreaterEqual(value.count("<redacted>"), 3)

    def test_open_failures_have_actionable_safe_hints(self):
        for failure, expected in (
            (FileNotFoundError(2, "The system cannot find the file specified"), "不存在或设备尚未连接"),
            (PermissionError(13, "Access is denied"), "可能已被其他程序占用"),
        ):
            with self.subTest(expected=expected):
                module = SimpleNamespace(Serial=lambda **kwargs: (_ for _ in ()).throw(failure))
                with patch.object(serial_probe, "_serial_module", return_value=module):
                    with self.assertRaisesRegex(serial_probe.SerialProbeError, expected):
                        serial_probe.probe("COM14", 1_500_000)

    def test_prompted_login_is_one_shot_and_port_closes(self):
        instance = LoginFakeSerial(port="COM14", baudrate=1500000, timeout=0.15, write_timeout=1)
        fake_module = SimpleNamespace(Serial=lambda **_kwargs: instance)
        with patch.object(serial_probe, "_serial_module", return_value=fake_module):
            result = serial_probe.probe("COM14", 1_500_000, username="root", password="test-only-pass")
        self.assertTrue(result["read_only"])
        self.assertEqual(result["command_count"], 7)
        self.assertTrue(instance.closed)
        self.assertTrue(any(w == b"root\n" for w in instance.writes))
        self.assertTrue(any(w == b"test-only-pass\n" for w in instance.writes))
        self.assertNotIn("test-only-pass", repr(result))

    def test_password_only_prompt_has_explicit_errors(self):
        empty = PasswordOnlyFakeSerial()
        with self.assertRaisesRegex(serial_probe.SerialProbeError, "要求密码"):
            serial_probe._login(empty, "", "")
        supplied = PasswordOnlyFakeSerial()
        serial_probe._login(supplied, "", "test-only-pass")


if __name__ == "__main__":
    unittest.main()
