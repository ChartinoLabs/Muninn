"""Parse HP Comware 'display counters {inbound | outbound} interface' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated, unwrap_names
from muninn.parsers.hp_comware._comware_fields import (
    columns,
    insert,
    lines,
    number,
    port,
    table,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_counters_bound_interface import (
        DisplayCountersBoundInterfaceResultWithNulls,
    )


class Counters(TypedDict, total=False):
    """Packet counters which may exceed the display width."""

    total_packets: int | str
    broadcast_packets: int | str
    multicast_packets: int | str
    error_packets: int | str


class DisplayCountersBoundInterfaceResult(TypedDict):
    """Reported packet counters by interface."""

    interfaces: dict[InterfaceName, Counters]


_KEYS = ("total_packets", "broadcast_packets", "multicast_packets", "error_packets")
_HEADER = "Interface Total (pkts) Broadcast (pkts) Multicast (pkts) Err (pkts)"


@register(OS.HP_COMWARE, "display counters inbound interface")
@register(OS.HP_COMWARE, "display counters outbound interface")
class DisplayCountersBoundInterfaceParser(
    BaseParser[
        DisplayCountersBoundInterfaceResult,
        "DisplayCountersBoundInterfaceResultWithNulls",
    ]
):
    """Parse 'display counters {inbound | outbound} interface'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> DisplayCountersBoundInterfaceResult:
        """Parse the output of 'display counters {inbound | outbound} interface'."""
        interfaces: dict[str, Counters] = {}
        rows = lines(output, aligned=True)
        data = table(rows, _HEADER)
        ends = [m.end() for m in re.finditer(r"\(pkts\)", rows[0])]
        for row in unwrap_names(data):
            if row.lstrip() in (
                'Overflow: More than 14 digits (7 digits for column "Err").',
                "--: Not supported.",
            ):
                continue
            name, *values = row.split()
            if 0 < len(values) < len(_KEYS):
                values = columns(row, [row.index(name) + len(name), *ends[:-1]])
            if len(values) != len(_KEYS):
                raise ValueError(f"Invalid counters: {row}")
            counters = {
                key: value if value == "Overflow" else number(value, row)
                for key, value in zip(_KEYS, values, strict=True)
                if populated(value)
            }
            insert(interfaces, port(name, row), cast(Counters, counters), row)
        if not interfaces:
            raise ValueError("Missing interface counters")
        return {"interfaces": interfaces}
