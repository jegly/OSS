"""Per-port USB data blocking with USBGuard.

USBGuard can refuse devices by the physical port they arrive on:

    block via-port "1-2"

Charging is unaffected, only the data lines are. Every physical port has more
than one kernel name — a USB 2.0 name and a SuperSpeed one that live on
different root hubs — and *both* must be blocked or the device just falls back
to the other. Which names belong to which port differs per machine, so they are
read from sysfs rather than written down.

Detection does not depend on the Type-C or Thunderbolt drivers being loaded.
They are often blacklisted on hardened systems, in which case
``/sys/class/typec`` does not exist; the ports are still there as ordinary root
hub ports and are paired by their position instead.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

SYSFS_USB = Path("/sys/bus/usb/devices")
SYSFS_TYPEC = Path("/sys/class/typec")
SYSFS_MODULE = Path("/sys/module")

#: A kernel port name: bus-port, optionally with hub nesting (1-2.3).
PORT_NAME = re.compile(r"^[0-9]+-[0-9]+(?:\.[0-9]+)*$")

_HUB_PORT = re.compile(r"^usb(\d+)-port(\d+)$")

#: USB class codes that matter when deciding what a block would take away.
HID_CLASS = "03"
NETWORK_CLASSES = ("02", "0a", "e0")  # CDC, CDC-data, wireless controller


class PortError(ValueError):
    """A port change we refuse to write."""


@dataclass
class Port:
    """One physical connector and every kernel name it answers to."""

    label: str
    names: tuple[str, ...]
    kind: str = "port"  # usb-c | usb-a | port
    side: str = ""
    #: True when the pairing of names was worked out from position, not read
    #: from the Type-C driver. Worth saying, because it is a guess.
    inferred: bool = False
    devices: list[str] = field(default_factory=list)
    has_input: bool = False
    has_network: bool = False

    @property
    def key(self) -> str:
        return ",".join(self.names)


@dataclass
class Detection:
    ports: list[Port] = field(default_factory=list)
    typec_loaded: bool = False
    thunderbolt_loaded: bool = False
    notes: list[str] = field(default_factory=list)


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


@dataclass
class _RootPort:
    bus: int
    number: int
    speed: int
    parent: str
    location: tuple[str, str, str]

    @property
    def name(self) -> str:
        return f"{self.bus}-{self.number}"


def _root_ports(sysfs: Path) -> list[_RootPort]:
    """Every root hub port that is a real, user-reachable connector."""
    found: list[_RootPort] = []
    try:
        hubs = sorted(sysfs.glob("usb[0-9]*"))
    except OSError:
        return found
    for hub in hubs:
        bus = hub.name[3:]
        if not bus.isdigit():
            continue
        try:
            speed = int(_read(hub / "speed") or 0)
        except ValueError:
            speed = 0
        try:
            parent = str(hub.resolve().parent)
        except OSError:
            parent = ""
        for port_dir in sorted(hub.glob(f"*/usb{bus}-port*")):
            match = _HUB_PORT.match(port_dir.name)
            if not match:
                continue
            # "hotplug" is a connector somebody can plug into. "hardwired" is the
            # webcam or fingerprint reader; "not used" is a header with nothing on it.
            if _read(port_dir / "connect_type") != "hotplug":
                continue
            loc = port_dir / "physical_location"
            found.append(
                _RootPort(
                    bus=int(bus),
                    number=int(match.group(2)),
                    speed=speed,
                    parent=parent,
                    location=(
                        _read(loc / "panel"),
                        _read(loc / "horizontal_position"),
                        _read(loc / "vertical_position"),
                    ),
                )
            )
    return found


def _typec_ports(typec: Path) -> list[tuple[str, tuple[str, ...]]]:
    """``[(portN, (usb names...))]`` from the Type-C class, when it is present."""
    out: list[tuple[str, tuple[str, ...]]] = []
    try:
        entries = sorted(typec.glob("port[0-9]*"))
    except OSError:
        return out
    for entry in entries:
        if "-" in entry.name:  # port0-partner and friends
            continue
        names = []
        try:
            children = sorted(entry.iterdir())
        except OSError:
            continue
        for child in children:
            match = _HUB_PORT.match(child.name)
            if match:
                names.append(f"{match.group(1)}-{match.group(2)}")
        if names:
            out.append((entry.name, tuple(names)))
    return out


def _attached(sysfs: Path, port: Port) -> None:
    """Fill in what is plugged in now, and whether blocking it would hurt."""
    for name in port.names:
        device = sysfs / name
        if not device.is_dir():
            continue
        label = " ".join(
            part for part in (_read(device / "manufacturer"), _read(device / "product")) if part
        )
        port.devices.append(label or name)
        classes = [_read(device / "bDeviceClass")]
        for interface in device.glob(f"{name}:*"):
            classes.append(_read(interface / "bInterfaceClass"))
            if any(interface.glob("net/*")):
                port.has_network = True
        if any(c.startswith(HID_CLASS) for c in classes):
            port.has_input = True
        if any(c.lower() in NETWORK_CLASSES for c in classes if c):
            port.has_network = True


def detect(
    sysfs: Path = SYSFS_USB,
    typec: Path = SYSFS_TYPEC,
    module: Path = SYSFS_MODULE,
) -> Detection:
    result = Detection(
        # typec_ucsi and ucsi_acpi are what actually populate /sys/class/typec on
        # laptops; blacklisting any of them leaves the class empty or absent.
        typec_loaded=typec.is_dir()
        or any((module / m).is_dir() for m in ("typec", "typec_ucsi", "ucsi_acpi")),
        thunderbolt_loaded=(module / "thunderbolt").is_dir(),
    )
    roots = _root_ports(sysfs)
    by_name = {rp.name: rp for rp in roots}

    # 1. Ports the Type-C driver describes: authoritative.
    claimed: set[str] = set()
    for index, (_port, names) in enumerate(_typec_ports(typec)):
        usable = tuple(n for n in names if n in by_name)
        if not usable:
            continue
        claimed.update(usable)
        sides = {by_name[n].location[0] for n in usable}
        result.ports.append(
            Port(f"USB-C port {index}", usable, kind="usb-c", side=sides.pop() if len(sides) == 1 else "")
        )

    # 2. Everything else, grouped by where it physically is.
    rest = [rp for rp in roots if rp.name not in claimed]
    groups: dict[tuple, list[_RootPort]] = {}
    for rp in rest:
        groups.setdefault((rp.parent, rp.location), []).append(rp)

    # Pairing by position only works inside one controller; a Thunderbolt
    # controller's USB hub has a different parent from the laptop's own xhci, so
    # the USB-C ports are gathered by location across parents when needed.
    loose: dict[tuple, list[_RootPort]] = {}
    for (parent, location), members in groups.items():
        loose.setdefault(location, []).extend(members)

    pending: list[Port] = []
    for location, members in sorted(loose.items(), key=lambda item: item[0]):
        slow = sorted((m for m in members if m.speed <= 480), key=lambda m: (m.bus, m.number))
        fast = sorted((m for m in members if m.speed > 480), key=lambda m: (m.bus, m.number))
        side = location[0] if location[0] not in ("", "unknown") else ""
        if slow and len(slow) == len(fast):
            # One USB 2.0 name and one SuperSpeed name per connector, matched in
            # order. Exact when there is one connector in the group; for several
            # (all the USB-C ports share a location) it relies on the firmware
            # numbering them the same way round — true of every laptop checked,
            # but a guess, so the page says so.
            for s, f in zip(slow, fast):
                pending.append(
                    Port(
                        "", (s.name, f.name),
                        kind="usb-c" if len(slow) > 1 or _is_thunderbolt_hub(f, rest) else "usb-a",
                        side=side, inferred=len(slow) > 1,
                    )
                )
        else:
            for m in slow + fast:
                pending.append(Port("", (m.name,), side=side, inferred=True))

    counters: dict[str, int] = {}
    for port in pending:
        base = {"usb-c": "USB-C", "usb-a": "USB-A"}.get(port.kind, "USB")
        counters[base] = counters.get(base, 0) + 1
        port.label = f"{base} {counters[base]}" + (f" ({port.side})" if port.side else "")
    result.ports.extend(pending)

    for port in result.ports:
        _attached(sysfs, port)

    if not result.typec_loaded:
        result.notes.append(
            "The Type-C drivers (typec / ucsi_acpi) are not loaded — blacklisted or "
            "not present — so the "
            "kernel does not say which names belong to which USB-C connector. "
            "They were paired by position instead — check the names shown."
        )
    return result


def _is_thunderbolt_hub(root: _RootPort, rest: list[_RootPort]) -> bool:
    """A SuperSpeed port whose controller is separate from the main xhci."""
    others = {r.parent for r in rest if r.speed <= 480}
    return root.parent not in others


# --------------------------------------------------------------------------- #
#  rules.conf editing
# --------------------------------------------------------------------------- #


def _line(name: str) -> str:
    return f'block via-port "{name}"'


_BLOCK_LINE = re.compile(r'^block via-port "([^"]+)"\s*$')


def blocked_names(rules_text: str) -> set[str]:
    return {m.group(1) for line in rules_text.splitlines() if (m := _BLOCK_LINE.match(line))}


def edit_rules(rules_text: str, block: list[str], unblock: list[str]) -> str:
    """Return *rules_text* with the given ports blocked and unblocked.

    The same edit the manual ``sed`` commands make: any existing line for a name
    is dropped, then blocks are put at the very top. USBGuard uses the first
    rule that matches, so a block below an ``allow`` would do nothing. Running
    it twice never adds a duplicate.
    """
    for name in (*block, *unblock):
        if not PORT_NAME.match(name):
            raise PortError(f"{name!r} is not a USB port name")
    touched = set(block) | set(unblock)

    kept = []
    for line in rules_text.splitlines():
        match = _BLOCK_LINE.match(line)
        if match and match.group(1) in touched:
            continue
        kept.append(line)

    # After any leading comment header, before the first real rule.
    at = 0
    while at < len(kept) and (not kept[at].strip() or kept[at].lstrip().startswith("#")):
        at += 1
    new = [_line(name) for name in block]
    out = kept[:at] + new + kept[at:]
    return "\n".join(out) + "\n"


def from_payload(data: dict) -> dict:
    """Validate a usb_ports payload from the GUI (this runs as root)."""
    if not isinstance(data, dict):
        raise PortError("usb ports payload is not an object")
    out = {}
    for key in ("block", "unblock"):
        names = data.get(key, [])
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
            raise PortError(f"{key} must be a list of port names")
        for name in names:
            if not PORT_NAME.match(name):
                raise PortError(f"{name!r} is not a USB port name")
        out[key] = sorted(set(names))
    if set(out["block"]) & set(out["unblock"]):
        raise PortError("a port cannot be blocked and unblocked in the same change")
    if not out["block"] and not out["unblock"]:
        raise PortError("no port changes were given")
    return out
