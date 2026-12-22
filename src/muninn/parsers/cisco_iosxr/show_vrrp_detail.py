"""IOS-XR VRRP group details."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_vrrp_detail import ShowVrrpDetailResultWithNulls

TransitionTime = Annotated[
    str, SchemaDoc("Date and time of the state change including the time zone.")
]
GroupNumber = Annotated[str, SchemaDoc("VRRP group number.")]


class Transition(TypedDict):
    """State transition at a recorded time."""

    from_state: str
    to_state: str
    reason: str


class TrackedObject(TypedDict):
    """Priority adjustment for a tracked object."""

    state: str
    decrement: int


class VrrpGroup(TypedDict, total=False):
    """VRRP master, backup or slave attributes."""

    label: str
    slave_count: int
    slave_to: str
    state: str
    state_changes: int
    last_state_change: str
    state_change_history: dict[TransitionTime, Transition]
    last_resign_sent: str
    last_resign_received: str
    virtual_ip: str
    secondary_virtual_ips: list[str]
    unused_secondary_virtual_ips: list[str]
    virtual_mac: str
    virtual_mac_state: str
    master_router: str
    master_router_priority: int
    version: int
    advertise_time_sec: int
    master_down_timer: float
    master_down_timer_formula: str
    minimum_delay_sec: int
    reload_delay_sec: int
    priority: int
    configured_priority: int
    preempt: bool
    preempt_minimum_delay_sec: int
    bfd_enabled: bool
    bfd_state: str
    bfd_interval_ms: int
    bfd_multiplier: int
    bfd_remote_ip: str
    tracked_items_up: int
    tracked_items_total: int
    tracked_decrement: int
    tracked_objects: dict[InterfaceName, TrackedObject]


class VrrpInterface(TypedDict):
    """Groups by IP version and virtual router ID."""

    ipv4_groups: NotRequired[dict[GroupNumber, VrrpGroup]]
    ipv6_groups: NotRequired[dict[GroupNumber, VrrpGroup]]


_HEADER = re.compile(rf"({INTERFACE_NAME}) - IPv([46]) vrID (\d+)")
_TRANSITION = re.compile(r"(\w+ +\d+ [\d:.]+ \w+)\s+(\w+)\s+->\s+(\w+)\s+(.+)")


def _state(group: VrrpGroup, line: str) -> bool:
    if m := re.fullmatch(r"Label (\S+) \((\d+) slaves\)", line):
        group["label"] = m[1]
        group["slave_count"] = int(m[2])
    elif m := re.fullmatch(r"Slave to (\S+)", line):
        group["slave_to"] = m[1]
    elif m := re.fullmatch(r"State is (\w+)", line):
        if "state" in group:
            raise ValueError(f"Duplicate VRRP state: {line}")
        group["state"] = m[1]
    elif m := re.fullmatch(r"(\d+) state changes, last state change (\S+)", line):
        group["state_changes"] = int(m[1])
        group["last_state_change"] = m[2]
    elif m := _TRANSITION.fullmatch(line):
        history = group.setdefault("state_change_history", {})
        if m[1] in history:
            raise ValueError(f"Duplicate VRRP transition time: {line}")
        history[m[1]] = Transition(from_state=m[2], to_state=m[3], reason=m[4])
    elif m := re.fullmatch(r"Last resign sent:\s+(\S+)", line):
        group["last_resign_sent"] = m[1]
    elif m := re.fullmatch(r"Last resign received:\s+(\S+)", line):
        group["last_resign_received"] = m[1]
    else:
        return False
    return True


def _addresses(group: VrrpGroup, line: str) -> bool:
    if m := re.fullmatch(r"Virtual IP address is (\S+)", line):
        group["virtual_ip"] = m[1]
    elif m := re.fullmatch(r"Secondary Virtual IP address is (\S+)", line):
        group.setdefault("secondary_virtual_ips", []).append(m[1])
    elif m := re.fullmatch(r"Secondary Virtual IP address (\S+)", line):
        group.setdefault("unused_secondary_virtual_ips", []).append(m[1])
    elif m := re.fullmatch(
        rf"Virtual MAC address is ({MAC_ADDRESS}), state is (\w+)", line
    ):
        group["virtual_mac"] = m[1]
        group["virtual_mac_state"] = m[2]
    elif m := re.fullmatch(r"Master router is ([^,\s]+)(?:, priority (\d+))?", line):
        group["master_router"] = m[1]
        if m[2]:
            group["master_router_priority"] = int(m[2])
    else:
        return False
    return True


def _settings(group: VrrpGroup, line: str) -> bool:
    if m := re.fullmatch(r"Version is (\d+)", line):
        group["version"] = int(m[1])
    elif m := re.fullmatch(r"Advertise time (\d+) secs", line):
        group["advertise_time_sec"] = int(m[1])
    elif m := re.fullmatch(r"Master Down Timer (\d+\.\d+) \((.+)\)", line):
        group["master_down_timer"] = float(m[1])
        group["master_down_timer_formula"] = m[2]
    elif m := re.fullmatch(r"Minimum delay (\d+) sec, reload delay (\d+) sec", line):
        group["minimum_delay_sec"] = int(m[1])
        group["reload_delay_sec"] = int(m[2])
    elif m := re.fullmatch(r"Current priority (\d+)", line):
        group["priority"] = int(m[1])
    elif m := re.fullmatch(r"Configured priority (\d+), may preempt", line):
        group["configured_priority"] = int(m[1])
        group["preempt"] = True
    elif m := re.fullmatch(r"minimum delay (\d+) secs", line):
        group["preempt_minimum_delay_sec"] = int(m[1])
    else:
        return False
    return True


def _tracking(group: VrrpGroup, line: str) -> None:
    if m := re.fullmatch(
        r"BFD enabled: state (\w+), interval (\d+) ms multiplier (\d+) remote IP (\S+)",
        line,
    ):
        group["bfd_enabled"] = True
        group["bfd_state"] = m[1]
        group["bfd_interval_ms"] = int(m[2])
        group["bfd_multiplier"] = int(m[3])
        group["bfd_remote_ip"] = m[4]
    elif m := re.fullmatch(r"Tracked items: (\d+)/(\d+) up: (\d+) decrement", line):
        group["tracked_items_up"] = int(m[1])
        group["tracked_items_total"] = int(m[2])
        group["tracked_decrement"] = int(m[3])
    elif m := re.fullmatch(rf"({INTERFACE_NAME})\s+(\w+)\s+(\d+)", line):
        name = canonical_interface_name(m[1], os=OS.CISCO_IOSXR)
        objects = group.setdefault("tracked_objects", {})
        if name in objects:
            raise ValueError(f"Duplicate tracked object: {name}")
        objects[name] = TrackedObject(state=m[2], decrement=int(m[3]))
    elif line.startswith(
        (
            "Tracked items:",
            "BFD enabled:",
            "Virtual IP address ",
            "Virtual MAC address ",
            "Master router is ",
            "State is ",
        )
    ):
        raise ValueError(f"Malformed VRRP detail: {line}")


@register(
    OS.CISCO_IOSXR,
    r"show vrrp(?:(?: (?P<family>ipv4|ipv6))? (?P<interface>[A-Za-z][A-Za-z-]* ?\d\S*)"
    r"(?: (?P<group>\d+))?)? detail",
    doc_template="show vrrp [[<family>] <interface> [<group>]] detail",
)
class ShowVrrpDetailParser(
    BaseParser[dict[InterfaceName, VrrpInterface], "ShowVrrpDetailResultWithNulls"]
):
    """Parse IOS-XR VRRP details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.FHRP})

    @classmethod
    def parse(cls, output: str) -> dict[InterfaceName, VrrpInterface]:
        """Keep slave groups separate from their named masters."""
        result: dict[str, VrrpInterface] = {}
        group = None
        for line in map(str.strip, output.splitlines()):
            if header := _HEADER.fullmatch(line):
                if group is not None and "state" not in group:
                    raise ValueError("Missing VRRP state")
                name = canonical_interface_name(header[1], os=OS.CISCO_IOSXR)
                interface = result.setdefault(name, {})
                groups = (
                    interface.setdefault("ipv4_groups", {})
                    if header[2] == "4"
                    else interface.setdefault("ipv6_groups", {})
                )
                if header[3] in groups:
                    raise ValueError(f"Duplicate VRRP group: {line}")
                group = VrrpGroup()
                groups[header[3]] = group
            elif re.search(r" - IPv[46] vrID\b", line):
                raise ValueError(f"Malformed VRRP group: {line}")
            elif group is not None and not any(
                handler(group, line) for handler in (_state, _addresses, _settings)
            ):
                _tracking(group, line)
        if not group or "state" not in group:
            raise ValueError("Missing VRRP state")
        return result
