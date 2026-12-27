"""Read shared VLAN and group fields from FED snooping output."""

import re
from typing import TypedDict

from muninn.parsers.iosxe._columns import MISSING, is_unset
from muninn.parsers.iosxe._fed_ifm import interface_name
from muninn.parsers.iosxe._fed_mcast import FSET, asic_ids, read_attribute, unique_label
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    counter_value,
    is_placeholder,
)
from muninn.parsers.iosxe._multicast import read_fields
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME


class Port(TypedDict, total=False):
    """Optional member interface, tunnel handle, and forwarding flags."""

    port: str
    handle: str
    ec_member: str
    group_oif: str
    mrouter_flag: str
    hw_flag: str
    remote_set: str


_PORT = (
    rf"(?:port:)?({INTERFACE_NAME}(?:\.VNI\d+)?)"
    rf"(?:\s+\(Port:({INTERFACE_NAME}|{MISSING})\)|\s*\((0x[\da-fA-F]+|{MISSING})\)"
    rf"|\s+\(ec_member:({INTERFACE_NAME}|{MISSING})\)(?:\s+\(group_oif:({CELL})\)"
    rf"\s+\(mrouter_flag:({CELL})\))?)?"
)


def _port(match: re.Match[str], lines: Lines) -> Port:
    details = Port()
    if match[2] and not is_unset(match[2]):
        details["port"] = interface_name(match[2])
    if match[3] and not is_unset(match[3]):
        details["handle"] = match[3]
    if match[4] and not is_unset(match[4]):
        details["ec_member"] = interface_name(match[4])
    if match[5] and not is_placeholder(match[5]):
        details["group_oif"] = match[5]
    if match[6] and not is_placeholder(match[6]):
        details["mrouter_flag"] = match[6]
    if flags := lines.take(rf"\(hw_flag:({CELL})\)\s+\(remote_set:({CELL})\)"):
        if not is_placeholder(flags[1]):
            details["hw_flag"] = flags[1]
        if not is_placeholder(flags[2]):
            details["remote_set"] = flags[2]
    return details


def _ports(fields: dict, key: str, header: re.Match[str], lines: Lines) -> None:
    ports: dict[str, Port] = {}
    if (count := counter_value(header[2], header[0])) is not None:
        if key not in {"member_ports", "mrouter_ports"}:
            raise ValueError(f"Unexpected port count: {header[0]}")
        add(fields, key + "_count", count, header[0])
    while match := lines.client(_PORT):
        port = _port(match, lines)
        if port and key.startswith("flood_"):
            raise ValueError(f"Unexpected flood port details: {match[0]}")
        add(ports, interface_name(match[1]), port, match[0])
    add(fields, key, list(ports), header[0])
    details = {name: info for name, info in ports.items() if info}
    if details:
        add(fields, key + "_details", details, header[0])


def snooping_fields(
    rows: list[str], labels: dict[str, str], numbers: set[str], ports: dict[str, str]
) -> dict:
    """Collect ports, per-ASIC MCIDs, and labeled attributes of one entry."""
    fields: dict = {}
    lines = Lines("\n".join(rows))
    lines.take(r"-+")
    seen: set[str] = set()
    while lines.rows:
        if match := lines.take(
            r"(Member ports|Mrouter ports|Flood ports|Mrouter PortQ|"
            r"Flood PortQ)\s*:\s*(.*)"
        ):
            if match[1] not in ports:
                raise ValueError(f"Unexpected port section: {match[0]}")
            _ports(fields, ports[match[1]], match, lines)
        elif match := lines.take(rf"Mcid Asic\[(\d+)\]\s*:\s*({CELL})"):
            unique_label(match[0], seen)
            asic_ids(fields, "mcid_by_asic", match)
        elif match := lines.take(FSET):
            unique_label(match[0], seen)
            read_fields(fields, match[0], (FSET,), set())
        else:
            read_attribute(fields, lines.rows.popleft(), labels, numbers, seen)
    return fields
