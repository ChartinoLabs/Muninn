"""Parse IOS-XE 'show interfaces <interface> mac-accounting' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._switching import interface_key
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interfaces_mac_accounting import (
        ShowInterfacesMacAccountingResultWithNulls,
    )

MacAddress = Annotated[str, SchemaDoc("MAC address in dotted notation.")]

_DIRECTION = rf"(Input|Output)\s*\(({NUMBER}) free\)"
_TRAFFIC = rf"({NUMBER}) packets,\s*({NUMBER}) bytes"
_ADDRESS = re.compile(
    rf"({MAC_ADDRESS})\(({NUMBER})\):\s*{_TRAFFIC}"
    rf"(?:,\s*last:\s*(?:({NUMBER})ms ago|(never)|{MISSING}))?"
)
_TOTAL = re.compile(rf"Total:\s*{_TRAFFIC}")


class Traffic(TypedDict):
    """Packet and byte counts."""

    packets: NotRequired[int]
    bytes: NotRequired[int]


class MacEntry(Traffic):
    """Accounting counters and time since the last packet for one address."""

    index: NotRequired[
        Annotated[
            int, SchemaDoc("Number printed in parentheses after the MAC address.")
        ]
    ]
    last_ms_ago: NotRequired[int | str]


class DirectionAccounting(TypedDict):
    """Free entries, address counters, and the printed total for one direction."""

    free: NotRequired[int]
    mac_addresses: NotRequired[dict[MacAddress, MacEntry]]
    total: NotRequired[Traffic]


class InterfaceAccounting(TypedDict):
    """MAC accounting sections present on an interface."""

    input: NotRequired[DirectionAccounting]
    output: NotRequired[DirectionAccounting]


class ShowInterfacesMacAccountingResult(TypedDict):
    """MAC accounting by interface and traffic direction."""

    interfaces: dict[InterfaceName, InterfaceAccounting]


def _traffic(packets: str, octets: str) -> Traffic:
    result = Traffic()
    if packets.isdecimal():
        result["packets"] = int(packets)
    if octets.isdecimal():
        result["bytes"] = int(octets)
    return result


def _direction(free: str, rows: list[str]) -> DirectionAccounting:
    entry = DirectionAccounting()
    if free.isdecimal():
        entry["free"] = int(free)
    for line in rows:
        if match := _ADDRESS.fullmatch(line):
            mac, index, packets, octets, last, never = match.groups()
            counters = MacEntry(**_traffic(packets, octets))
            if index.isdecimal():
                counters["index"] = int(index)
            if never:
                counters["last_ms_ago"] = never
            elif last and last.isdecimal():
                counters["last_ms_ago"] = int(last)
            add(entry.setdefault("mac_addresses", {}), mac, counters, line)
        elif (total := _TOTAL.fullmatch(line)) and "total" not in entry:
            entry["total"] = _traffic(total[1], total[2])
        else:
            raise ValueError(f"Unexpected MAC accounting row: {line}")
    return entry


def _interface(rows: list[str]) -> InterfaceAccounting:
    entry = InterfaceAccounting()
    for heading, body in blocks(rows, _DIRECTION):
        if heading[1].lower() in entry:
            raise ValueError(f"Repeated MAC accounting direction: {heading[0]}")
        if heading[1] == "Input":
            entry["input"] = _direction(heading[2], body)
        else:
            entry["output"] = _direction(heading[2], body)
    if not entry:
        raise ValueError("Missing MAC accounting directions")
    return entry


@register(
    OS.CISCO_IOSXE,
    rf"show interfaces (?P<interface>{INTERFACE_ARGUMENT}) mac-accounting",
    doc_template="show interfaces <interface> mac-accounting",
)
class ShowInterfacesMacAccountingParser(
    BaseParser[
        ShowInterfacesMacAccountingResult, "ShowInterfacesMacAccountingResultWithNulls"
    ]
):
    """Parse MAC accounting for one selected interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesMacAccountingResult:
        """Read separate input and output address tables per interface."""
        interfaces: dict[str, InterfaceAccounting] = {}
        for header, rows in blocks(cli_lines(output), rf"({INTERFACE_NAME})"):
            name = interface_key(header, interfaces)
            interfaces[name] = _interface(rows)
        if not interfaces:
            raise ValueError("Missing MAC accounting interfaces")
        return {"interfaces": interfaces}
