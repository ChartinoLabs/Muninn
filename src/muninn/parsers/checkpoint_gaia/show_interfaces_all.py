"""Parse Check Point Gaia 'show interfaces all' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.checkpoint_gaia._gaia_fields import insert, lines, number
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.checkpoint_gaia.show_interfaces_all import (
        ShowInterfacesAllResultWithNulls,
    )


InstanceId = Annotated[str, SchemaDoc("Gaia instance number.")]


class Counters(TypedDict, total=False):
    """Counters for one direction of traffic."""

    bytes: int
    packets: int
    errors: int
    dropped: int
    overruns: int
    carrier: int
    frame: int


class Statistics(TypedDict, total=False):
    """Interface transmit and receive statistics."""

    tx: Counters
    rx: Counters


class Interface(TypedDict, total=False):
    """Interface settings, link state, addresses, and statistics."""

    state: str
    mac_addr: str
    type: str
    link_state: str
    mtu: int
    auto_negotiation: str
    auto_negotiation_interface: str
    speed_mbps: int
    speed_gbps: int
    speed: str
    speed_interface: str
    ipv6_autoconfig: str
    duplex: str
    duplex_interface: str
    monitor_mode: str
    link_speed: str
    link_speed_interface: str
    comments: str
    ipv4_addresses: list[str]
    ipv6_addresses: list[str]
    ipv6_local_link_addresses: list[str]
    statistics: Statistics


class UnnamedInterface(Interface, total=False):
    """Single interface with no printed name to key within an instance."""

    instance: InstanceId


class ShowInterfacesAllResult(TypedDict, total=False):
    """Named interfaces, optionally grouped by instance, or an unnamed block."""

    instances: dict[InstanceId, dict[InterfaceName, Interface]]
    interfaces: dict[InterfaceName, Interface]
    interface: UnnamedInterface


_FIELDS = {
    "state",
    "mac-addr",
    "type",
    "link-state",
    "instance",
    "mtu",
    "ipv6-autoconfig",
    "monitor-mode",
    "comments",
}
_INHERITED = {"auto-negotiation", "speed", "duplex", "link-speed"}
_ADDRESSES = {"ipv4-address", "ipv6-address", "ipv6-local-link-address"}
_COMMON_COUNTERS = ("bytes", "packets", "errors", "dropped", "overruns")
_COUNTERS = {
    "TX": (*_COMMON_COUNTERS, "carrier"),
    "RX": (*_COMMON_COUNTERS, "frame"),
}


def _statistics(rows: list[str]) -> Statistics:
    stats: dict[str, Counters] = {}
    for row in rows:
        direction, *cells = re.split(r"\s+(?=\S+:)", row)
        keys = _COUNTERS.get(direction)
        if not keys or not cells:
            raise ValueError(f"Invalid statistics: {row}")
        counters: dict[str, int] = {}
        for cell in cells:
            key, sep, value = cell.partition(":")
            if not sep or key not in keys:
                raise ValueError(f"Invalid counter: {row}")
            keys = keys[keys.index(key) + 1 :]
            if populated(value):
                counters[key] = number(value, row)
        insert(stats, direction.lower(), cast(Counters, counters), row)
    if not stats:
        raise ValueError("Missing counters after Statistics:")
    return cast(Statistics, stats)


def _field(entry: dict, row: str) -> None:
    parts = row.split(maxsplit=1)
    label = parts[0]
    if label not in _FIELDS | _INHERITED | _ADDRESSES:
        raise ValueError(f"Invalid interface field: {row}")
    if len(parts) == 1 and label != "comments":
        raise ValueError(f"Missing interface value: {row}")
    value = parts[1] if len(parts) > 1 else ""
    key = label.replace("-", "_")
    if label in _INHERITED and (parent := re.fullmatch(r"(.+?)\s+\((\S+)\)", value)):
        value = parent[1]
        if populated(parent[2]):
            entry[key + "_interface"] = canonical_interface_name(
                parent[2], os=OS.CHECKPOINT_GAIA
            )
    if not populated(value) or value.lower() in {"not configured", "not available"}:
        return
    if label in _ADDRESSES:
        entry.setdefault(key + "es", []).append(value)
    elif label == "mtu":
        entry[key] = number(value, row)
    elif label == "speed" and value.endswith(("M", "G")):
        _speed(entry, value)
    else:
        entry[key] = value


def _speed(entry: dict, value: str) -> None:
    amount = value[:-1].strip()
    if amount.isdecimal():
        entry["speed_mbps" if value.endswith("M") else "speed_gbps"] = int(amount)
    elif populated(amount):
        entry["speed"] = value


def _interface(rows: list[str]) -> UnnamedInterface:
    entry: dict = {}
    seen: set[str] = set()
    for index, row in enumerate(rows):
        if row == "Statistics:":
            entry["statistics"] = _statistics(rows[index + 1 :])
            break
        label = row.split()[0]
        if label in seen and label not in _ADDRESSES:
            raise ValueError(f"Duplicate interface field: {row}")
        seen.add(label)
        _field(entry, row)
    if not entry.keys() - {"instance"}:
        raise ValueError(f"Missing interface details: {rows}")
    return cast(UnnamedInterface, entry)


def _blocks(rows: list[str]) -> list[tuple[str | None, list[str]]]:
    blocks: list[tuple[str | None, list[str]]] = []
    for line in rows:
        row = line.strip()
        if match := re.fullmatch(r"Interface\s+(\S+)", row):
            if blocks and blocks[0][0] is None:
                raise ValueError(f"Unexpected data before {row}: {blocks[0][1]}")
            blocks.append(
                (canonical_interface_name(match[1], os=OS.CHECKPOINT_GAIA), [])
            )
        else:
            if not blocks:
                blocks.append((None, []))
            blocks[-1][1].append(row)
    return blocks


@register(
    OS.CHECKPOINT_GAIA,
    r"show interface (?P<name>[^\s|]+)",
    doc_template="show interface <name>",
)
@register(OS.CHECKPOINT_GAIA, "show interfaces all")
class ShowInterfacesAllParser(
    BaseParser[ShowInterfacesAllResult, "ShowInterfacesAllResultWithNulls"]
):
    """Parse 'show interfaces all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesAllResult:
        """Parse the output of 'show interfaces all'."""
        result = ShowInterfacesAllResult()
        data = lines(output, "show interfaces all", alias=r"show interface [^\s|]+")
        for name, rows in _blocks(data):
            entry = _interface(rows)
            if name is None:
                result["interface"] = entry
            elif "instance" in entry:
                instance = entry.pop("instance")
                interfaces = result.setdefault("instances", {}).setdefault(instance, {})
                insert(interfaces, name, entry, f"Interface {name}")
            else:
                insert(
                    result.setdefault("interfaces", {}),
                    name,
                    entry,
                    f"Interface {name}",
                )
        return result
