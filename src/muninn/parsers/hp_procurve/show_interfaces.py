"""Parse HP ProCurve 'show interfaces' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_procurve._procurve_fields import (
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
    from muninn.nulls.hp_procurve.show_interfaces import ShowInterfacesResultWithNulls


class Counters(TypedDict, total=False):
    """Port counters and flow control settings."""

    total_bytes: int
    total_frames: int
    errors_rx: int
    drops_tx: int
    flow_control: str
    bcast_limit: int


class ShowInterfacesResult(TypedDict):
    """Counters by port."""

    interfaces: dict[InterfaceName, Counters]


_HEADER = "Port Total Bytes Total Frames Errors Rx Drops Tx Ctrl"
_COUNTERS = ("total_bytes", "total_frames", "errors_rx", "drops_tx")


@register(OS.HP_PROCURVE, "show interfaces")
class ShowInterfacesParser(
    BaseParser[ShowInterfacesResult, "ShowInterfacesResultWithNulls"]
):
    """Parse 'show interfaces'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesResult:
        """Read the output of 'show interfaces'."""
        rows = lines(output, cls.command, "Status and Counters - Port Counters")
        result = ShowInterfacesResult(interfaces={})
        for row, cells in table(rows, f"Flow {_HEADER}", f"Flow Bcast {_HEADER} Limit"):
            name, *counts, flow = cells[:6]
            entry = cast(
                Counters,
                {
                    key: number(value, row)
                    for key, value in zip(_COUNTERS, counts, strict=True)
                    if populated(value)
                },
            )
            if populated(flow):
                entry["flow_control"] = flow
            if len(cells) == 7 and populated(cells[6]):
                entry["bcast_limit"] = number(cells[6], row)
            if not entry:
                raise ValueError(f"Missing counters: {row}")
            insert(result["interfaces"], port(name, row), entry, row)
        return result
