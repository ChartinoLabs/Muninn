"""Parse IOS-XE LISP IPv4 away tables."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, counter_value
from muninn.parsers.iosxe._lisp_instance import (
    LOCATOR,
    ROUTER,
    InstanceId,
    RouterId,
    heading,
    instances,
    table_rows,
    values,
)
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv4_away import LispIpv4AwayResultWithNulls


class AwayEntry(TypedDict):
    """Producer and age of an away prefix."""

    producer: NotRequired[str]
    created: NotRequired[str]


class AwayTable(TypedDict):
    """Reported count and away prefixes."""

    entries: NotRequired[int]
    prefixes: dict[Prefix, AwayEntry]


class LispIpv4AwayResult(TypedDict):
    """Away tables by router, instance, and VRF."""

    routers: dict[RouterId, dict[InstanceId, dict[VrfName, AwayTable]]]


_HEADER = (
    r"LISP Away Table for router lisp (?P<router>\d+) \((?P<vrf>\S+)\) IID (?P<iid>\d+)"
)
_ROW = re.compile(rf"({IPV4_PREFIX})\s+({CELL})\s+({CELL})")


def _table(rows: list[str]) -> AwayTable:
    count = re.fullmatch(rf"Entries:\s+({CELL})", rows[0])
    if not count:
        raise ValueError(f"Invalid away count: {rows[0]}")
    if len(rows) < 2 or rows[1].split() != ["Prefix", "Producer", "Created"]:
        raise ValueError(f"Expected away columns: {rows[1:2]}")
    prefixes: dict[str, AwayEntry] = {}
    for row in table_rows(rows[1:], _ROW):
        if not (m := _ROW.fullmatch(row)):
            raise ValueError(f"Invalid away entry: {row}")
        entry = cast(AwayEntry, values(producer=m[2], created=m[3]))
        add(prefixes, m[1], entry, row)
    table = AwayTable(prefixes=prefixes)
    total = counter_value(count[1], rows[0])
    if total is not None:
        table["entries"] = total
    if not prefixes and total != 0:
        raise ValueError(f"Missing away entries: {rows[0]}")
    return table


@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} ipv4 away(?: (?P<eid>{IPV4_ADDRESS}(?:/\d+)?))?",
    doc_template=(
        "show lisp locator-table <locator-table> instance-id <instance-id>"
        " ipv4 away [<eid>]"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"{ROUTER} ipv4 away(?: (?P<eid>{IPV4_ADDRESS}(?:/\d+)?))?",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 away [<eid>]",
)
class ShowLispIpv4AwayParser(
    BaseParser[LispIpv4AwayResult, "LispIpv4AwayResultWithNulls"]
):
    """Parse LISP IPv4 away tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> LispIpv4AwayResult:
        """Read IPv4 away tables."""
        result = LispIpv4AwayResult(routers={})
        for router, iid, rows in instances(output, _HEADER):
            match = heading(_HEADER, rows[0], router, iid)
            if len(rows) == 1:
                raise ValueError(f"Missing away table: {rows[0]}")
            tables = (
                result["routers"]
                .setdefault(match["router"], {})
                .setdefault(match["iid"], {})
            )
            add(tables, match["vrf"], _table(rows[1:]), rows[0])
        return result
