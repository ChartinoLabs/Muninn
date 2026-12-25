"""Parse IOS-XE 'show nve interface <interface> detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import (
    Fields,
    add,
    interface,
    present,
    quantity,
    read_field,
)
from muninn.parsers.iosxe._nve import NveStatistics, addresses, detail_lines, statistics
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nve_interface_detail import (
        ShowNveInterfaceDetailResultWithNulls,
    )


VniMode = Annotated[str, SchemaDoc("VNI mode, such as L2CP.")]


class VniCount(TypedDict):
    """VNI count for a mode, including the optional auto count."""

    count: NotRequired[int]
    auto: NotRequired[int]


class SourceInterface(TypedDict):
    """Source interface with its primary addresses and VRF identifier."""

    name: str
    primary: NotRequired[list[str]]
    vrf: NotRequired[str]


class NveInterface(TypedDict):
    """State, encapsulation, and counters for one NVE interface."""

    admin_state: NotRequired[str]
    oper_state: NotRequired[str]
    encapsulation: NotRequired[str]
    multicast_bum_encapsulation: NotRequired[str]
    bgp_host_reachability: NotRequired[str]
    vxlan_dport: NotRequired[int]
    load_interval_seconds: NotRequired[int]
    group_based_policy: NotRequired[str]
    vni_numbers: NotRequired[dict[VniMode, VniCount]]
    source_interface: NotRequired[SourceInterface]
    tunnel_interfaces: NotRequired[list[str]]
    statistics: NotRequired[NveStatistics]


class ShowNveInterfaceDetailResult(TypedDict):
    """NVE details by interface name."""

    interfaces: dict[InterfaceName, NveInterface]


_HEADER = re.compile(
    rf"Interface: ({INTERFACE_NAME}), State: Admin ([^,]+), Oper ([^,]+)"
    r"(?:, Encapsulation: ([^,]+),)?"
)
_SOURCE = re.compile(rf"({INTERFACE_NAME}) \(primary:\s*(.*?) vrf:\s*(\S*)\)")
_COUNT = re.compile(
    r"(\S+) (not set|not available|\S+)(?: \(auto ([^)]+)\))?(?: |$)", re.I
)


def _source(value: str) -> SourceInterface:
    match = _SOURCE.fullmatch(value)
    if not match:
        raise ValueError
    name, primary, vrf = match.groups()
    source = SourceInterface(name=interface(name))
    if present(primary) and (ips := addresses(primary)):
        source["primary"] = ips
    if present(vrf):
        source["vrf"] = vrf
    return source


def _counts(value: str) -> dict[str, VniCount]:
    counts: dict[str, VniCount] = {}
    while value:
        match = _COUNT.match(value)
        if not match:
            raise ValueError
        mode, count, auto = match.groups()
        entry = VniCount()
        if present(count):
            entry["count"] = int(count)
        if auto and present(auto):
            entry["auto"] = int(auto)
        add(counts, mode, entry, value)
        value = value[match.end() :]
    return counts


def _tunnels(value: str) -> list[str] | None:
    names = [name for name in value.split() if present(name)]
    if not all(INTERFACE_NAME_RE.fullmatch(name) for name in names):
        raise ValueError
    return [interface(name) for name in names] or None


_FIELDS: Fields = {
    "Encapsulation": ("encapsulation", str),
    "Multicast BUM encapsulation": ("multicast_bum_encapsulation", str),
    "Group-based policy": ("group_based_policy", str),
    "Load interval": ("load_interval_seconds", quantity("seconds")),
    "VNI number": ("vni_numbers", _counts),
    "source-interface": ("source_interface", _source),
    "tunnel interface": ("tunnel_interfaces", _tunnels),
}


def _field(entry: dict[str, object], line: str) -> None:
    if line.startswith("BGP host reachability:"):
        value = line.removeprefix("BGP host reachability:").strip()
        state, _, port = value.partition(", VxLAN dport:")
        if "," in state:
            raise ValueError
        port = port.strip()
        if present(state):
            add(entry, "bgp_host_reachability", state, line)
        if present(port):
            add(entry, "vxlan_dport", int(port), line)
    else:
        read_field(entry, _FIELDS, line)


def _entry(header: re.Match[str], rows: list[str]) -> NveInterface:
    entry: dict[str, object] = {}
    for key, value in zip(
        ("admin_state", "oper_state", "encapsulation"), header.groups()[1:], strict=True
    ):
        if value and present(value):
            entry[key] = value
    for index, line in enumerate(rows):
        line = line.strip()
        if line.startswith("Pkts In"):
            entry["statistics"] = statistics(rows[index:])
            break
        try:
            _field(entry, line)
        except ValueError as exc:
            raise ValueError(f"Invalid NVE interface field: {line}") from exc
    return cast(NveInterface, entry)


@register(
    OS.CISCO_IOSXE,
    r"show nve interface (?P<interface>nve\s?\d+) detail",
    doc_template="show nve interface <interface> detail",
)
class ShowNveInterfaceDetailParser(
    BaseParser[ShowNveInterfaceDetailResult, "ShowNveInterfaceDetailResultWithNulls"]
):
    """Parse NVE interface details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VXLAN})

    @classmethod
    def parse(cls, output: str) -> ShowNveInterfaceDetailResult:
        """Read the interface header and any reported settings and counters."""
        rows = detail_lines(output)
        header = _HEADER.fullmatch(rows[0].strip()) if rows else None
        if not header:
            raise ValueError(f"Invalid NVE interface header: {rows[:1]}")
        return {"interfaces": {interface(header[1]): _entry(header, rows[1:])}}
