"""Shared IOS-XE L2FIB records, bridge ports, and forwarding adjacencies."""

import re
from collections.abc import Iterator
from ipaddress import ip_address
from typing import Annotated, NotRequired, TypedDict

from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._evpn import (
    Fields,
    add,
    interface,
    lines,
    present,
    read_field,
)
from muninn.parsers.iosxe._fields import blocks
from muninn.parsers.iosxe._l2route import MacAddress
from muninn.parsers.iosxe._mpls import NUMBER
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.schema import InterfaceName, SchemaDoc

OutputListId = Annotated[str, SchemaDoc("L2FIB output list ID.")]
PathListId = Annotated[str, SchemaDoc("L2FIB path list ID.")]


class ForwardingPath(TypedDict):
    """Label or VNI and endpoint printed after the path type."""

    path_type: NotRequired[str]
    label: NotRequired[int]
    vni: NotRequired[int]
    endpoint: str


class PathListPort(TypedDict):
    """A path list reference with its first displayed path."""

    type: NotRequired[str]
    path_count: NotRequired[int]
    path_list_type: NotRequired[str]
    path: ForwardingPath
    more_paths: NotRequired[bool]


class Ports(TypedDict):
    """Local bridge ports by interface and remote ports by path list."""

    interfaces: NotRequired[dict[InterfaceName, str]]
    path_lists: NotRequired[dict[PathListId, PathListPort]]


class OutputList(TypedDict):
    """Output list reference and printed port count."""

    olist: NotRequired[int]
    ports: NotRequired[int]


class Adjacency(TypedDict):
    """Forwarding information for a unicast MAC address."""

    output_list: NotRequired[OutputList]
    interface: NotRequired[str]
    type: NotRequired[str]
    path_list_id: NotRequired[int]
    path_list: NotRequired[PathListPort]
    local_vni: NotRequired[int]
    local_address: NotRequired[str]
    remote_vni: NotRequired[int]
    remote_address: NotRequired[str]


def fib_lines(output: str) -> list[str]:
    """Strip command echoes while retaining colon-prefixed continuations."""
    return list(lines(command_body(output, r"sh(?:ow)? l2fib .+")))


def entries(
    rows: list[str], label: str, key: str = r"\d+"
) -> Iterator[tuple[str, list[str]]]:
    """Read records beginning with a labeled identifier."""
    if not rows:
        raise ValueError(f"Missing {label}")
    for header, body in blocks(rows, rf"{label}\s*:\s*({key})"):
        yield header[1], body


def fields(
    body: list[str], readers: Fields, repeated: str
) -> tuple[dict[str, object], list[str]]:
    """Read single fields and collect the field with colon-only continuations."""
    values: dict[str, object] = {}
    items: list[str] = []
    continuing = False
    for row in body:
        label, sep, value = row.partition(":")
        label = label.strip()
        if not sep or (not label and not continuing):
            raise ValueError(f"Invalid L2FIB field: {row}")
        continuing = not label or label == repeated
        if continuing:
            if present(value.strip()):
                items.append(value.strip())
        else:
            try:
                read_field(values, readers, label + ":" + value)
            except ValueError as exc:
                raise ValueError(f"Invalid L2FIB field: {row}") from exc
    return values, items


def path(value: str) -> ForwardingPath:
    """Distinguish label@address from VNI:address, retaining IPv6 colons."""
    match = re.fullmatch(rf"\[([^]]+)\]{NUMBER}([@:])(\S+)", value)
    if not match:
        raise ValueError(f"Invalid L2FIB path: {value}")
    try:
        ip_address(match[4])
    except ValueError as exc:
        raise ValueError(f"Invalid L2FIB path: {value}") from exc
    entry = ForwardingPath(endpoint=match[4])
    if present(match[1]):
        entry["path_type"] = match[1]
    if not match[2]:
        return entry
    if match[3] == "@":
        entry["label"] = int(match[2])
    else:
        entry["vni"] = int(match[2])
    return entry


_LOCAL = re.compile(rf"(\S+)\s+({INTERFACE_NAME})")
_PATH_LIST = re.compile(
    rf"(?:(\S+)\s+)?PL:(\d+)\({NUMBER}\)\s+T:(\S+)\s+(\S+)(\s+\.\.\.)?"
)


def path_port(row: str) -> tuple[str, PathListPort]:
    """Read a path list and any truncation marker without inferring more paths."""
    match = _PATH_LIST.fullmatch(row)
    if not match:
        raise ValueError(f"Invalid L2FIB port: {row}")
    try:
        entry = PathListPort(path=path(match[5]))
    except ValueError as exc:
        raise ValueError(f"Invalid L2FIB port: {row}") from exc
    if match[1] and present(match[1]):
        entry["type"] = match[1]
    if match[3]:
        entry["path_count"] = int(match[3])
    if present(match[4]):
        entry["path_list_type"] = match[4]
    if match[6]:
        entry["more_paths"] = True
    return match[2], entry


def add_port(ports: Ports, row: str) -> None:
    """Keep local and remote identifiers in distinct collections."""
    if local := _LOCAL.fullmatch(row):
        add(ports.setdefault("interfaces", {}), interface(local[2]), local[1], row)
    else:
        key, entry = path_port(row)
        add(ports.setdefault("path_lists", {}), key, entry, row)


def output_list(row: str) -> OutputList:
    """Parse an output list adjacency."""
    match = re.fullmatch(rf"Olist:\s*{NUMBER},\s*Ports:\s*{NUMBER}", row)
    if not match:
        raise ValueError(f"Invalid output list: {row}")
    entry = OutputList()
    if match[1]:
        entry["olist"] = int(match[1])
    if match[2]:
        entry["ports"] = int(match[2])
    return entry


def adjacency(row: str) -> Adjacency:
    """Read a local, replicated, tunneled, or control-plane adjacency."""
    if row.startswith("Olist:"):
        return Adjacency(output_list=output_list(row))
    if local := _LOCAL.fullmatch(row):
        return Adjacency(type=local[1], interface=interface(local[2]))
    if pair := re.fullmatch(rf"(\S+)\s+L:{NUMBER}:(\S+)\s+R:{NUMBER}:(\S+)", row):
        result = Adjacency(type=pair[1])
        if pair[2]:
            result["local_vni"] = int(pair[2])
        if present(pair[3]):
            ip_address(pair[3])
            result["local_address"] = pair[3]
        if pair[4]:
            result["remote_vni"] = int(pair[4])
        if present(pair[5]):
            ip_address(pair[5])
            result["remote_address"] = pair[5]
        return result
    key, entry = path_port(row)
    return Adjacency(path_list_id=int(key), path_list=entry)


def add_unicast(table: dict[MacAddress, Adjacency], row: str) -> None:
    """Read a MAC and its adjacency from either bridge-domain view."""
    match = re.fullmatch(rf"({MAC_ADDRESS})\s+(.+)", row)
    if not match:
        raise ValueError(f"Invalid unicast row: {row}")
    try:
        entry = adjacency(match[2])
    except ValueError as exc:
        raise ValueError(f"Invalid unicast row: {row}") from exc
    add(table, match[1], entry, row)
