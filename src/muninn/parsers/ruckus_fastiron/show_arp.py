"""Parse Ruckus FastIron 'show arp' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.ruckus_fastiron._fastiron import (
    blocks,
    columns,
    fields,
    insert,
    lines,
    port,
    take,
    take_total,
)
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS_RE
from muninn.registry import register
from muninn.schema import NeighborAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ruckus_fastiron.show_arp import ShowArpResultWithNulls


class ArpEntry(TypedDict, total=False):
    """One binding, including the printed number on numbered tables."""

    number: int
    protocol: str
    age_minutes: int | str
    age: int | str
    mac_address: str
    type: str
    interface: str
    port: str
    status: str
    vlan: int


class ShowArpResult(TypedDict, total=False):
    """Bindings by address, scoped by routing instance when shown."""

    all_arps: int
    maximum_capacity: int
    total_arp_entries: int
    entries: dict[NeighborAddress, ArpEntry]
    routing_instances: dict[VrfName, dict[NeighborAddress, list[ArpEntry]]]


def _cells(row: str, heading: str) -> list[str]:
    labels = re.sub(
        r"IP Address|MAC Address|Hardware Addr|Age \(min\)",
        lambda m: m[0].replace(" ", "_"),
        heading,
    )
    values = row.split()
    if len(values) != len(labels.split()):
        values = columns(row, labels)
    if (
        not re.fullmatch(IPV4_ADDRESS, values[1])
        or not any(values[2:])
        or (heading.startswith("No.") and not values[0].isdecimal())
    ):
        raise ValueError(f"Invalid ARP row: {row}")
    return values


def _binding(row: str, heading: str) -> tuple[str, ArpEntry]:
    if heading.startswith("No."):
        index, address, mac, kind, age, name, status, *vid = _cells(row, heading)
        entry = cast(
            ArpEntry,
            fields(
                row,
                "number status vlan",
                (index, status, vid[0] if vid else None),
                numbers=("number", "vlan"),
            ),
        )
        if populated(name):
            entry["port"] = port(name, row)
        if populated(age):
            entry["age"] = int(age) if age.isdecimal() else age
    else:
        protocol, address, age, mac, kind, name = _cells(row, heading)
        entry = ArpEntry()
        if populated(protocol):
            entry["protocol"] = protocol
        if populated(name):
            entry["interface"] = port(name, row)
        if populated(age):
            entry["age_minutes"] = int(age) if age.isdecimal() else age
    if populated(mac):
        if not MAC_ADDRESS_RE.fullmatch(mac):
            raise ValueError(f"Invalid MAC address: {row}")
        entry["mac_address"] = mac
    if populated(kind):
        entry["type"] = kind
    return address, entry


def _instance(rows: list[str]) -> dict[str, list[ArpEntry]]:
    heading = take(
        rows, r"No\.\s+IP Address\s+MAC Address\s+Type\s+Age\s+Port\s+Status"
    )
    entries: dict[str, list[ArpEntry]] = {}
    for row in rows:
        address, entry = _binding(row, heading[0])
        # Two observations can agree in every column except the row number.
        bindings = entries.setdefault(address, [])
        if entry in bindings:
            raise ValueError(f"Duplicate ARP row: {row}")
        bindings.append(entry)
    if not entries:
        raise ValueError("Missing routing instance entries")
    return entries


def _table(rows: list[str]) -> ShowArpResult:
    entries: dict[str, ArpEntry] = {}
    result = ShowArpResult(entries=entries)
    numbered = rows[0].startswith("All ARPs:")
    if numbered:
        summary = take(rows, r"All ARPs: (\d+), maximum capacity: (\d+)")
        result["all_arps"] = int(summary[1])
        result["maximum_capacity"] = int(summary[2])
        heading = take(rows, r"No\.\s+IP\s+MAC\s+Type\s+Age\s+Port\s+Status\s+VLAN")
        total = take_total(rows, "Total ARP Entries")
        if total is not None:
            result["total_arp_entries"] = total
    else:
        heading = take(
            rows, r"Protocol\s+Address\s+Age \(min\)\s+Hardware Addr\s+Type\s+Interface"
        )
    for row in rows:
        ip, entry = _binding(row, heading[0])
        insert(entries, ip, entry, row)
    if not entries:
        raise ValueError("Missing ARP entries")
    return result


@register(OS.RUCKUS_FASTIRON, "show arp")
class ShowArpParser(BaseParser[ShowArpResult, "ShowArpResultWithNulls"]):
    """Parse 'show arp'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowArpResult:
        """Parse the output of 'show arp'."""
        rows = lines(output, cls.command, aligned=True)
        if not rows[0].startswith("Total number of ARP entries:"):
            return _table(rows)
        count = take(rows, r"Total number of ARP entries: (\d+)")
        instances: dict[str, dict[str, list[ArpEntry]]] = {}
        for header, body in blocks(rows, r"Entries in (.+) routing instance:"):
            insert(instances, header[1], _instance(body), header[0])
        return {"routing_instances": instances, "total_arp_entries": int(count[1])}
