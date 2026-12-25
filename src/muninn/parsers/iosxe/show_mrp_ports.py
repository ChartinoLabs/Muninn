"""Parse IOS-XE show mrp ports."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines
from ._lag import interface, present
from ._switching_ports import port_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mrp_ports import ShowMrpPortsResultWithNulls

RingId = Annotated[str, SchemaDoc("MRP ring ID.")]


class MrpPort(TypedDict, total=False):
    """Status of an assigned ring port."""

    status: str


class MrpRing(TypedDict):
    """Port status by name, empty for an unassigned ring."""

    ports: dict[InterfaceName, MrpPort]


class ShowMrpPortsResult(TypedDict):
    """MRP port tables by ring."""

    rings: dict[RingId, MrpRing]


def _ports(lines: list[str]) -> dict[str, MrpPort]:
    if (
        len(lines) < 2
        or lines[0].split() != ["PortName", "Status"]
        or not SEPARATOR_DASH_RE.fullmatch(lines[1].strip())
    ):
        raise ValueError(f"Invalid MRP ports heading: {lines[:2]}")
    ports: dict[str, MrpPort] = {}
    for line in port_lines(lines[2:], 0, lines[0].index("Status")):
        name, _, status = line.strip().partition(" ")
        status = status.strip()
        if not present(name) and not present(status):
            continue
        if not INTERFACE_NAME_RE.fullmatch(name):
            raise ValueError(f"Invalid MRP port: {line}")
        entry: MrpPort = {"status": status} if present(status) else {}
        add(ports, interface(name), entry, line)
    return ports


@register(OS.CISCO_IOSXE, "show mrp ports")
class ShowMrpPortsParser(BaseParser[ShowMrpPortsResult, "ShowMrpPortsResultWithNulls"]):
    """Parse show mrp ports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.REDUNDANCY, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMrpPortsResult:
        """Read each ring, retaining explicitly empty port tables."""
        rings: dict[str, MrpRing] = {}
        for header, body in blocks(
            cli_lines(output, aligned=True), r"\s*Ring ID\s*:\s*(\d+)"
        ):
            add(rings, header[1], MrpRing(ports=_ports(body)), header[0])
        if not rings:
            raise ValueError("Missing MRP rings")
        return {"rings": rings}
