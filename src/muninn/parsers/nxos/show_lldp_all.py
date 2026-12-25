"""Parse 'show lldp all' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_lldp_all import ShowLldpAllResultWithNulls


class LldpInterface(TypedDict, total=False):
    """Reported transmit, receive, and DCBX settings."""

    tx: str
    rx: str
    dcbx: str


class ShowLldpAllResult(TypedDict):
    """LLDP settings by interface."""

    interfaces: dict[InterfaceName, LldpInterface]


_ROW = re.compile(
    rf"Interface Information:\s+({INTERFACE_NAME})\s+Enable \(tx/rx/dcbx\):\s+"
    r"(N/A|[^/\s]*)/(N/A|[^/\s]*)/(N/A|[^/\s]*)",
    re.I,
)


@register(OS.CISCO_NXOS, "show lldp all")
class ShowLldpAllParser(BaseParser[ShowLldpAllResult, "ShowLldpAllResultWithNulls"]):
    """Read LLDP enable flags for each interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LLDP, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLldpAllResult:
        """Parse 'show lldp all' output."""
        interfaces: dict[str, LldpInterface] = {}
        for line in lines(output, "show lldp all"):
            if not (match := _ROW.fullmatch(line)):
                raise ValueError(f"Invalid LLDP interface: {line}")
            name = canonical_interface_name(match[1], os=OS.CISCO_NXOS)
            entry = LldpInterface()
            if not placeholder(match[2]):
                entry["tx"] = match[2]
            if not placeholder(match[3]):
                entry["rx"] = match[3]
            if not placeholder(match[4]):
                entry["dcbx"] = match[4]
            insert(interfaces, name, entry, line)
        if not interfaces:
            raise ValueError("No LLDP interfaces")
        return ShowLldpAllResult(interfaces=interfaces)
