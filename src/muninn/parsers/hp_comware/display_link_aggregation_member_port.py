"""Parse HP Comware 'display link-aggregation member-port' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_comware._aggregation import AGGREGATE, SYSTEM, aggregation_rows
from muninn.parsers.hp_comware._comware_fields import blocks, insert, number, port
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_link_aggregation_member_port import (
        DisplayLinkAggregationMemberPortResultWithNulls,
    )


class LacpPort(TypedDict, total=False):
    """Local or remote LACP parameters."""

    port_number: int
    port_priority: int
    oper_key: int
    flag: str
    system_priority: str
    system_id: str


class Member(LacpPort):
    """Member port parameters with optional LACP exchange."""

    aggregate_interface: str
    local: NotRequired[LacpPort]
    remote: NotRequired[LacpPort]
    received_lacp_packets: NotRequired[int]
    illegal_packets: NotRequired[int]
    sent_lacp_packets: NotRequired[int]


class DisplayLinkAggregationMemberPortResult(TypedDict):
    """Member ports by interface."""

    interfaces: dict[InterfaceName, Member]


_HEADER = re.compile(rf"({INTERFACE_NAME}):")
_COUNT = re.compile(
    r"(Received LACP Packets|Illegal|Sent LACP Packets):\s*(\S+) packet\(s\)"
)
_KEYS = {
    "Port Number": "port_number",
    "Port Priority": "port_priority",
    "Oper-Key": "oper_key",
}


def _parameter(section: dict, row: str) -> None:
    label, sep, value = row.partition(":")
    value = value.strip()
    if not sep or label not in (*_KEYS, "Flag", "System ID"):
        raise ValueError(f"Invalid LACP parameter: {row}")
    if not populated(value):
        return
    if label in _KEYS:
        insert(section, _KEYS[label], number(value, row), row)
    elif label == "Flag" and re.fullmatch(r"\{[^{}]*\}", value):
        insert(section, "flag", value, row)
    elif label == "System ID" and (match := SYSTEM.fullmatch(value)):
        insert(section, "system_priority", match[1], row)
        insert(section, "system_id", match[2], row)
    else:
        raise ValueError(f"Invalid LACP value: {row}")


def _member(rows: list[str]) -> Member:
    if not rows or not (match := AGGREGATE.fullmatch(rows[0])):
        raise ValueError(f"Missing aggregate: {rows[:1]}")
    entry: dict = {"aggregate_interface": port(match[1], rows[0])}
    section = entry
    for row in rows[1:]:
        if row in ("Local:", "Remote:"):
            section = {}
            insert(entry, row[:-1].lower(), section, row)
        elif count := _COUNT.fullmatch(row):
            key = (
                "illegal_packets"
                if count[1] == "Illegal"
                else count[1].lower().replace(" ", "_")
            )
            if populated(count[2]):
                insert(entry, key, number(count[2], row), row)
        else:
            _parameter(section, row)
    return cast(Member, entry)


@register(OS.HP_COMWARE, "display link-aggregation member-port")
class DisplayLinkAggregationMemberPortParser(
    BaseParser[
        DisplayLinkAggregationMemberPortResult,
        "DisplayLinkAggregationMemberPortResultWithNulls",
    ]
):
    """Parse 'display link-aggregation member-port'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LAG, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayLinkAggregationMemberPortResult:
        """Parse the output of 'display link-aggregation member-port'."""
        interfaces: dict[str, Member] = {}
        for header, rows in blocks(aggregation_rows(output), _HEADER):
            insert(interfaces, port(header[1], header[0]), _member(rows), header[0])
        return {"interfaces": interfaces}
