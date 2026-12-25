"""Common NX-OS IP interface headings, policy fields, and traffic counters."""

import re
from collections.abc import Callable
from typing import Any

from muninn.os import OS
from muninn.parsers.nxos._cli import counts, insert, lines, placeholder
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS_RE
from muninn.utils import canonical_interface_name

_STATUS = re.compile(
    rf"({INTERFACE_NAME}), Interface status: protocol-([^/]+)/link-([^/]+)/"
    r"admin-([^,]+), iod: ([^,\s]+),?(?: mode: (.+))?"
)
_COUNTER = re.compile(
    r"(Unicast|Multicast|Broadcast|Labeled) (packets|bytes)\s*:\s*(\S+)"
)
_POLICIES = {
    "multicast routing": "multicast_routing",
    "unicast reverse path forwarding": "unicast_reverse_path_forwarding",
    "load sharing": "load_sharing",
    "interface statistics last reset": "statistics_last_reset",
}


def interface(name: str) -> str:
    """Expand a printed interface abbreviation."""
    return canonical_interface_name(name, os=OS.CISCO_NXOS)


def parse_interfaces(
    output: str, family: str, parse_detail: Callable[[dict[str, Any], str], None]
) -> dict[str, Any]:
    """Keep unscoped blocks separate when the CLI omits VRF headings."""
    result: dict[str, Any] = {}
    ports: dict[str, Any] | None = None
    entry = None
    for line in lines(output, rf"show {family} interface(?: .+)?"):
        if header := re.fullmatch(
            rf'{family} Interface Status for VRF "([^"]+)"', line
        ):
            ports = {}
            insert(
                result.setdefault("vrfs", {}), header[1], {"interfaces": ports}, line
            )
            entry = None
        elif match := _STATUS.fullmatch(line):
            if ports is None:
                ports = result.setdefault("interfaces", {})
            entry = dict(
                protocol_status=match[2],
                link_status=match[3],
                admin_status=match[4],
                **counts(("iod",), [match[5]], line),
            )
            if match[6] and not placeholder(match[6]):
                entry["mode"] = match[6]
            insert(ports, interface(match[1]), entry, line)
        elif entry is None:
            raise ValueError(f"Expected {family} interface heading: {line}")
        else:
            parse_detail(entry, line)
    if not result:
        raise ValueError(f"No {family} interfaces")
    return result


def policy(entry: dict[str, Any], line: str, labels: dict[str, str]) -> bool:
    """Read labeled settings, preserving multiword modes and reset times."""
    label, sep, value = line.partition(":")
    key = labels.get(label.strip().lower())
    if not key or not sep:
        return False
    value = value.strip()
    if not placeholder(value):
        insert(entry, key, value, line)
    return True


def common_detail(entry: dict[str, Any], line: str, family: str) -> bool:
    """Read MTU, multicast membership, and IP statistics."""
    ipv4 = family == "IP"
    body = (
        line[len(family) + 1 :] if line.lower().startswith(family.lower() + " ") else ""
    )
    if policy(entry, body, _POLICIES):
        return True
    units = " bytes" if ipv4 else ""
    if mtu := re.fullmatch(rf"MTU: (\S+){units} \((.+)\)", body):
        key = "ip_mtu_bytes" if ipv4 else "ipv6_mtu"
        insert(entry, "mtu_source", mtu[2], line)
        entry.update(counts((key,), [mtu[1]], line))
    elif re.fullmatch(r"multicast groups locally joined:(?: none)?", body):
        insert(entry, "multicast_groups", [], line)
    elif "multicast_groups" in entry and _groups(line, ipv4):
        entry["multicast_groups"].extend(line.split())
    elif not _traffic(entry, line, body, ipv4):
        return False
    return True


def _groups(line: str, ipv4: bool) -> bool:
    if ipv4:
        return all(IPV4_ADDRESS_RE.fullmatch(addr) for addr in line.split())
    return all(
        re.fullmatch(r"[a-fA-F0-9]*:[a-fA-F0-9:]+", addr) for addr in line.split()
    )


def _traffic(entry: dict[str, Any], line: str, body: str, ipv4: bool) -> bool:
    columns: tuple[str, ...] = ("forwarded", "originated", "consumed")
    heading, key = "interface RP-traffic statistics", "rp_traffic"
    if ipv4:
        columns = ("sent", "received", *columns)
        heading, key = "interface software stats", "software_stats"
    if body == f"{heading}: ({'/'.join(columns)})":
        insert(entry, key, {}, line)
        return True
    row = _COUNTER.fullmatch(line)
    if not row or key not in entry or (not ipv4 and row[1] in {"Broadcast", "Labeled"}):
        return False
    values = row[3].lower().replace("n/a", "-").split("/")
    if len(values) != len(columns):
        raise ValueError(f"Invalid traffic counters: {line}")
    counters = counts(columns, values, line)
    insert(entry[key], f"{row[1].lower()}_{row[2]}", counters, line)
    return True
