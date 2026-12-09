"""Per-port USB blocking: detection from sysfs, and the rules.conf edit."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from ossgui import catalogue, render, usbports  # noqa: E402


def _w(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _port(root: Path, bus: int, number: int, panel: str, hpos: str, vpos: str,
          connect: str = "hotplug") -> None:
    d = root / f"usb{bus}" / f"{bus}-0:1.0" / f"usb{bus}-port{number}"
    _w(d / "connect_type", connect)
    _w(d / "physical_location" / "panel", panel)
    _w(d / "physical_location" / "horizontal_position", hpos)
    _w(d / "physical_location" / "vertical_position", vpos)


class TestDetect(unittest.TestCase):
    def _tree(self) -> tuple[Path, Path, Path]:
        base = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(base, ignore_errors=True))
        sysfs = base / "usb"
        for bus, speed in ((1, 480), (2, 10000), (4, 10000)):
            _w(sysfs / f"usb{bus}" / "speed", str(speed))
        # USB-A left / right: one USB 2 and one SuperSpeed name each.
        _port(sysfs, 1, 3, "right", "right", "center")
        _port(sysfs, 2, 3, "right", "right", "center")
        _port(sysfs, 1, 4, "left", "center", "center")
        _port(sysfs, 2, 4, "left", "center", "center")
        # Two USB-C connectors sharing one location, as when typec is blacklisted.
        _port(sysfs, 1, 2, "top", "left", "upper")
        _port(sysfs, 1, 5, "top", "left", "upper")
        _port(sysfs, 4, 1, "top", "left", "upper")
        _port(sysfs, 4, 2, "top", "left", "upper")
        # Webcam and an unused header must never be offered.
        _port(sysfs, 1, 6, "unknown", "left", "upper", connect="hardwired")
        _port(sysfs, 1, 9, "unknown", "left", "upper", connect="not used")
        return sysfs, base / "typec", base / "module"

    def test_pairs_names_without_the_typec_driver(self) -> None:
        sysfs, typec, module = self._tree()
        found = usbports.detect(sysfs, typec, module)
        names = sorted(p.names for p in found.ports)
        self.assertEqual(
            names, [("1-2", "4-1"), ("1-3", "2-3"), ("1-4", "2-4"), ("1-5", "4-2")]
        )
        self.assertFalse(found.typec_loaded)
        self.assertTrue(found.notes)
        self.assertTrue(all(p.inferred for p in found.ports if p.kind == "usb-c"))

    def test_uses_typec_when_present(self) -> None:
        sysfs, typec, module = self._tree()
        (typec / "port0" / "usb1-port2").mkdir(parents=True)
        (typec / "port0" / "usb4-port1").mkdir(parents=True)
        (module / "typec").mkdir(parents=True)
        found = usbports.detect(sysfs, typec, module)
        first = [p for p in found.ports if p.label == "USB-C port 0"][0]
        self.assertEqual(first.names, ("1-2", "4-1"))
        self.assertFalse(first.inferred)
        self.assertTrue(found.typec_loaded)

    def test_flags_a_network_adapter(self) -> None:
        sysfs, typec, module = self._tree()
        dev = sysfs / "1-3"
        _w(dev / "product", "LAN")
        _w(dev / "bDeviceClass", "00")
        _w(dev / "1-3:1.0" / "bInterfaceClass", "ff")
        (dev / "1-3:1.0" / "net" / "eth0").mkdir(parents=True)
        found = usbports.detect(sysfs, typec, module)
        right = [p for p in found.ports if "1-3" in p.names][0]
        self.assertTrue(right.has_network)
        self.assertEqual(right.devices, ["LAN"])


class TestEditRules(unittest.TestCase):
    def test_block_goes_to_the_top_and_is_idempotent(self) -> None:
        once = usbports.edit_rules("allow\n", ["1-2", "4-1"], [])
        self.assertEqual(once, 'block via-port "1-2"\nblock via-port "4-1"\nallow\n')
        self.assertEqual(usbports.edit_rules(once, ["1-2", "4-1"], []), once)

    def test_block_lands_after_a_comment_header(self) -> None:
        out = usbports.edit_rules("# policy\n\nallow\n", ["1-3"], [])
        self.assertEqual(out, '# policy\n\nblock via-port "1-3"\nallow\n')

    def test_unblock_removes_only_that_port(self) -> None:
        text = 'block via-port "1-2"\nblock via-port "4-1"\nblock via-port "1-3"\nallow\n'
        out = usbports.edit_rules(text, [], ["1-2", "4-1"])
        self.assertEqual(out, 'block via-port "1-3"\nallow\n')
        self.assertEqual(usbports.blocked_names(out), {"1-3"})

    def test_rejects_injection(self) -> None:
        with self.assertRaises(usbports.PortError):
            usbports.edit_rules("allow\n", ['1-2"\nallow id *'], [])
        with self.assertRaises(usbports.PortError):
            usbports.from_payload({"block": ["1-2"], "unblock": ["1-2"]})
        with self.assertRaises(usbports.PortError):
            usbports.from_payload({"block": ["../x"], "unblock": []})


class TestIbusSection(unittest.TestCase):
    def test_renders_three_user_commands_and_no_root_commands(self) -> None:
        loaded = catalogue.load()
        section = loaded.section("input")
        plan = render.render_section(section, {"ibus_off": "off"})
        self.assertEqual(len(plan.user_commands), 3)
        self.assertFalse(plan.commands)
        argvs = [" ".join(c.argv) for c in plan.user_commands]
        self.assertTrue(any("pkill -x ibus-daemon" in a for a in argvs))
        self.assertTrue(any("im-config -n none" in a for a in argvs))
        self.assertTrue(any("--user mask org.freedesktop.IBus.session.GNOME.service" in a for a in argvs))


if __name__ == "__main__":
    unittest.main()
