"""Parse Brocade NetIron 'show monitor actual' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.brocade_netiron._netiron_fields import (
    MISSING,
    blocks,
    insert,
    lines,
    match,
    port,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_monitor_actual import (
        ShowMonitorActualResultWithNulls,
    )


class Monitor(TypedDict, total=False):
    """Mirror destinations by traffic direction."""

    input: str
    output: str


class ShowMonitorActualResult(TypedDict):
    """Traffic mirroring by monitored port."""

    monitored_ports: dict[InterfaceName, Monitor]


@register(OS.BROCADE_NETIRON, "show monitor actual")
class ShowMonitorActualParser(
    BaseParser[ShowMonitorActualResult, "ShowMonitorActualResultWithNulls"]
):
    """Parse 'show monitor actual'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowMonitorActualResult:
        """Parse the output of 'show monitor actual'."""
        monitored: dict[str, Monitor] = {}
        for header, rows in blocks(
            lines(output, cls.command), r"Monitored Port (\d+/\d+)"
        ):
            destinations: dict[str, str] = {}
            for row in rows:
                direction, destination = match(
                    rf"(Input|Output) traffic mirrored to:\s+(\d+/\d+|{MISSING})", row
                ).groups()
                insert(destinations, direction.lower(), destination, row)
            if not destinations:
                raise ValueError(f"Missing mirror destinations: {header[0]}")
            entry = cast(
                Monitor, {k: port(v) for k, v in destinations.items() if populated(v)}
            )
            insert(monitored, port(header[1]), entry, header[0])
        return {"monitored_ports": monitored}
