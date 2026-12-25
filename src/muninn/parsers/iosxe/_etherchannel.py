"""Port and aggregator sections shared by IOS-XE EtherChannel reports."""

import re
from collections.abc import Callable
from typing import TypedDict, cast

from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._lag import (
    LOCAL_HEADERS,
    LacpLocal,
    cells,
    columns,
    interface,
    local_info,
    present,
    seconds,
    split_port,
)
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE, MAC_ADDRESS_RE
from muninn.schema import InterfaceName

VALUE = r"((?i:not set)|\S+)"
FieldRows = dict[str, dict[str, Callable[[str], object]]]


def read_fields(
    line: str, patterns: FieldRows, data: dict[str, object], seen: set[str]
) -> None:
    """Read a labeled row, including lines with several assignments."""
    for pattern, fields in patterns.items():
        if match := re.fullmatch(pattern, line):
            if seen & fields.keys():
                raise ValueError(f"Duplicate EtherChannel field: {line}")
            seen.update(fields)
            data.update(columns(line, list(match.groups("")), fields))
            return
    raise ValueError(f"Unexpected EtherChannel row: {line}")


class LacpPartner(TypedDict, total=False):
    """Remote LACP information for a member."""

    flags: str
    priority: int
    device_id: str
    age_seconds: int | str
    admin_key: str
    oper_key: str
    port_number: str
    port_state: str


class MemberPort(TypedDict, total=False):
    """State, channel assignments, and LACP tables of a physical member."""

    port_state: str
    channel_group: str
    mode: str
    gcchange: str
    port_channel: str
    gc: str
    pseudo_port_channel: str
    port_index: int
    load: str
    protocol: str
    local: dict[InterfaceName, LacpLocal]
    partner: dict[InterfaceName, LacpPartner]
    age_in_current_state: str


_MEMBER: FieldRows = {
    r"Port state\s*=\s*(.+)": {"port_state": str},
    rf"Channel group\s*=\s*{VALUE}\s+Mode\s*=\s*(.+?)\s+Gcchange\s*=\s*{VALUE}": {
        "channel_group": str,
        "mode": str,
        "gcchange": str,
    },
    rf"Port-channel\s*=\s*{VALUE}\s+GC\s*=\s*{VALUE}"
    rf"\s+Pseudo port-channel\s*=\s*{VALUE}": {
        "port_channel": interface,
        "gc": str,
        "pseudo_port_channel": interface,
    },
    rf"Port index\s*=\s*{VALUE}\s+Load\s*=\s*{VALUE}\s+Protocol\s*=\s*(.+)": {
        "port_index": int,
        "load": str,
        "protocol": str,
    },
    r"Age of the port in the current state:\s*(.+)": {"age_in_current_state": str},
}
_PARTNER_HEADERS = {
    "LACP port Admin Oper Port Port",
    "Port Flags Priority Dev ID Age key Key Number State",
}


def _partner(line: str, header: str) -> LacpPartner:
    values = cells(line, header)[1:]
    if len(values) != 8 or (
        present(values[2]) and not MAC_ADDRESS_RE.fullmatch(values[2])
    ):
        raise ValueError(f"Invalid LACP partner: {line}")
    return cast(
        LacpPartner,
        columns(
            line,
            values,
            {
                "flags": str,
                "priority": int,
                "device_id": str,
                "age_seconds": seconds,
                "admin_key": str,
                "oper_key": str,
                "port_number": str,
                "port_state": str,
            },
        ),
    )


def member_port(lines: list[str]) -> MemberPort:
    """Parse one port, with optional local and partner LACP information."""
    data: dict[str, object] = {}
    seen: set[str] = set()
    local: dict[str, LacpLocal] = {}
    partner: dict[str, LacpPartner] = {}
    table = None
    header = ""
    for line in lines:
        line = split_port(line, header)
        if line in {"Local information:", "Partner's information:"}:
            table = line
        elif " ".join(line.split()) in LOCAL_HEADERS | _PARTNER_HEADERS:
            header = line
        elif table and INTERFACE_NAME_RE.fullmatch(name := line.split()[0]):
            if table == "Local information:":
                add(local, interface(name), local_info(line, header), line)
            else:
                add(partner, interface(name), _partner(line, header), line)
        else:
            read_fields(line, _MEMBER, data, seen)
    if local:
        data["local"] = local
    if partner:
        data["partner"] = partner
    if not data:
        raise ValueError("Missing member port data")
    return cast(MemberPort, data)


class PortLoad(TypedDict, total=False):
    """Per-port load and EtherChannel state."""

    index: int
    load: str
    ec_state: str
    num_bits: int


class PortChannel(TypedDict, total=False):
    """One aggregator and the ports assigned to it."""

    role: str
    age: str
    logical_slot_port: str
    num_ports: int
    gc: str
    hot_standby_port: str
    port_state: str
    protocol: str
    port_security: str
    fast_switchover: str
    fast_switchover_dampening: str
    ports: dict[InterfaceName, PortLoad]
    time_since_last_port_bundled: str
    last_port_bundled: str
    time_since_last_port_unbundled: str
    last_port_unbundled: str


_CHANNEL: FieldRows = {
    r"Age of the Port-channel\s*=\s*(.+)": {"age": str},
    rf"Logical slot/port\s*=\s*{VALUE}\s+Number of ports\s*=\s*{VALUE}": {
        "logical_slot_port": str,
        "num_ports": int,
    },
    rf"(?:GC\s*=\s*{VALUE}\s+)?HotStandBy port\s*=\s*{VALUE}": {
        "gc": str,
        "hot_standby_port": interface,
    },
    r"Port state\s*=\s*(.+)": {"port_state": str},
    r"Protocol\s*=\s*(.+)": {"protocol": str},
    r"Port security\s*=\s*(.+)": {"port_security": str},
    r"Fast-switchover\s*=\s*(.+)": {"fast_switchover": str},
    r"Fast-switchover Dampening\s*=\s*(.+)": {"fast_switchover_dampening": str},
    rf"Time since last port bundled:\s*{VALUE}\s+{VALUE}": {
        "time_since_last_port_bundled": str,
        "last_port_bundled": interface,
    },
    rf"Time since last port Un-bundled:\s*{VALUE}\s+{VALUE}": {
        "time_since_last_port_unbundled": str,
        "last_port_unbundled": interface,
    },
}


def _port_load(line: str, header: str) -> tuple[str, PortLoad]:
    parts = cells(line, header)
    if len(parts) > 5:
        parts[3:-1] = [" ".join(parts[3:-1])]
    if len(parts) != 5 or not INTERFACE_NAME_RE.fullmatch(parts[2]):
        raise ValueError(f"Invalid port load row: {line}")
    name = interface(parts.pop(2))
    load = columns(
        line,
        parts,
        {"index": int, "load": str, "ec_state": str, "num_bits": int},
    )
    return name, cast(PortLoad, load)


def _channel(lines: list[str]) -> PortChannel:
    data: dict[str, object] = {}
    seen: set[str] = set()
    ports: dict[str, PortLoad] = {}
    header = ""
    for line in lines:
        if " ".join(line.split()) == "Index Load Port EC state No of bits":
            header = line
        elif line in {
            "Ports in the Port-channel:",
            "------+------+------+------------------+-----------",
        }:
            continue
        elif header and not line.startswith("Time since "):
            name, load = _port_load(line, header)
            add(ports, name, load, line)
        else:
            read_fields(line, _CHANNEL, data, seen)
    if ports:
        data["ports"] = ports
    if not data:
        raise ValueError("Missing port-channel data")
    return cast(PortChannel, data)


def port_channels(lines: list[str]) -> dict[str, PortChannel]:
    """Read each aggregator under its port-channel interface."""
    channels: dict[str, PortChannel] = {}
    pattern = rf"Port-channel:\s+({INTERFACE_NAME})(?:\s+\((.+)\))?"
    for header, body in blocks(lines, pattern):
        entry = _channel(body)
        if header[2] and present(header[2]):
            entry["role"] = header[2]
        add(channels, interface(header[1]), entry, header[0])
    if not channels:
        raise ValueError("Missing port-channels")
    return channels
