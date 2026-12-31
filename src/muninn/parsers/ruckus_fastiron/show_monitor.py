"""Parse Ruckus FastIron 'show monitor' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.ruckus_fastiron._fastiron import (
    blocks,
    insert,
    lines,
    match_row,
    port,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ruckus_fastiron.show_monitor import ShowMonitorResultWithNulls


class MirrorPorts(TypedDict, total=False):
    """Mirror destinations for the two traffic directions."""

    input_mirrored_by: str
    output_mirrored_by: str


class ShowMonitorResult(TypedDict):
    """Mirror destinations by monitored port."""

    monitored_ports: dict[InterfaceName, MirrorPorts]


@register(OS.RUCKUS_FASTIRON, "show monitor")
class ShowMonitorParser(BaseParser[ShowMonitorResult, "ShowMonitorResultWithNulls"]):
    """Parse 'show monitor'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMonitorResult:
        """Parse the output of 'show monitor'."""
        ports: dict[str, MirrorPorts] = {}
        for header, rows in blocks(lines(output, cls.command), r"Monitored Port (\S+)"):
            if not rows:
                raise ValueError(f"Missing mirror destinations: {header[0]}")
            entry: dict[str, str] = {}
            for row in rows:
                direction, name = match_row(
                    r"(Input|Output) mirrored by\s*:\s*(\S*)", row
                ).groups()
                if populated(name):
                    insert(
                        entry, f"{direction.lower()}_mirrored_by", port(name, row), row
                    )
            insert(
                ports, port(header[1], header[0]), cast(MirrorPorts, entry), header[0]
            )
        return {"monitored_ports": ports}
