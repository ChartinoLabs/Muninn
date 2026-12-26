"""Parse IOS-XE show macsec hw output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_macsec_hw import ShowMacsecHwResultWithNulls


class Hardware(TypedDict):
    """Receive security associations in use on a capable interface."""

    rx_sa_in_use: NotRequired[int]


class ShowMacsecHwResult(TypedDict):
    """MACsec hardware usage by interface."""

    macsec_capable: dict[InterfaceName, Hardware]


@register(OS.CISCO_IOSXE, "show macsec hw")
class ShowMacsecHwParser(BaseParser[ShowMacsecHwResult, "ShowMacsecHwResultWithNulls"]):
    """Parse show macsec hw."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MACSEC})

    @classmethod
    def parse(cls, output: str) -> ShowMacsecHwResult:
        """Read show macsec hw output."""
        lines = Lines(command_body(output, "show macsec hw"))
        lines.expect(r"MACsec Capable Interface\s+RxSA Inuse")
        lines.expect("-+")
        interfaces: dict[str, Hardware] = {}
        while lines.rows:
            row = lines.expect(rf"({INTERFACE_NAME})\s*:\s*{NUMBER}?")
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            entry = Hardware()
            if row[2]:
                entry["rx_sa_in_use"] = int(row[2])
            add(interfaces, name, entry, row[0])
        if not interfaces:
            raise ValueError("Missing MACsec hardware rows")
        return {"macsec_capable": interfaces}
