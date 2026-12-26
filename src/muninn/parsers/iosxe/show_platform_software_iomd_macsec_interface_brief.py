"""Parse IOS-XE IOMD MACsec channel summaries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, cli_lines
from ._security import NUMBER, PLACEHOLDER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_iomd_macsec_interface_brief import (
        ShowPlatformSoftwareIomdMacsecInterfaceBriefResultWithNulls,
    )

Direction = Annotated[str, SchemaDoc("Secure channel direction (Tx or Rx).")]
ScIndex = Annotated[str, SchemaDoc("Secure channel index.")]


class Channel(TypedDict, total=False):
    """Association numbers, SCI, and hardware indices."""

    prev_an: int
    cur_an: int
    sci: str
    sa_index: int
    vport_index: int
    rule_index: int
    cipher: str


class ShowPlatformSoftwareIomdMacsecInterfaceBriefResult(TypedDict):
    """MACsec tables by direction, interface, and secure channel index."""

    port: int
    channels: dict[Direction, dict[InterfaceName, dict[ScIndex, Channel]]]


_COLUMNS = (
    r"i/f\s*\|\s*sc_idx\s*\|\s*Pre/Cur AN\s*\|\s*sci\s*\|"
    r"\s*sa/vp/rule idx\s*\|\s*cipher\s*\|"
)
_INDEX = rf"(?:(-?\d+)|{PLACEHOLDER})"
_ROW = (
    r"(\d+/\d+)\s*\|\s*(\d+)\s*\|\s*"
    rf"(?:{NUMBER}?\s*/\s*{NUMBER}?|{PLACEHOLDER})?\s*\|"
    rf"\s*({PLACEHOLDER}|[^\s|]*)\s*\|\s*"
    rf"(?:{_INDEX}?\s*/\s*{_INDEX}?\s*/\s*{_INDEX}?|{PLACEHOLDER})?\s*\|"
    rf"\s*({PLACEHOLDER}|[^\s|]*)\s*\|"
)


def _channel(row: re.Match[str]) -> Channel:
    entry = Channel()
    if row[3]:
        entry["prev_an"] = int(row[3])
    if row[4]:
        entry["cur_an"] = int(row[4])
    if has_value(row[5]):
        entry["sci"] = row[5]
    if row[6]:
        entry["sa_index"] = int(row[6])
    if row[7]:
        entry["vport_index"] = int(row[7])
    if row[8]:
        entry["rule_index"] = int(row[8])
    if has_value(row[9]):
        entry["cipher"] = row[9]
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show platform software iomd 1/0 macsec interface (?P<interface>\S+) brief",
    doc_template="show platform software iomd 1/0 macsec interface <interface> brief",
)
class ShowPlatformSoftwareIomdMacsecInterfaceBriefParser(
    BaseParser[
        ShowPlatformSoftwareIomdMacsecInterfaceBriefResult,
        "ShowPlatformSoftwareIomdMacsecInterfaceBriefResultWithNulls",
    ]
):
    """Parse IOMD MACsec channel summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MACSEC, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareIomdMacsecInterfaceBriefResult:
        """Read each secure channel table without conflating Tx and Rx."""
        lines = Lines.from_rows(cli_lines(output))
        port = lines.expect(r"Macsec info for Port:\s*(\d+)")
        result = ShowPlatformSoftwareIomdMacsecInterfaceBriefResult(
            port=int(port[1]), channels={}
        )
        while lines.rows:
            header = lines.expect(r"\|\s*(\S+) SC\s*\|")
            lines.expect(_COLUMNS)
            lines.expect(r"[-+]+\|")
            interfaces: dict[str, dict[str, Channel]] = {}
            while row := lines.take(_ROW):
                name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
                add(interfaces.setdefault(name, {}), row[2], _channel(row), row[0])
            if not interfaces:
                raise ValueError(f"Missing channel rows before: {lines.next_line}")
            add(result["channels"], header[1], interfaces, header[0])
        if not result["channels"]:
            raise ValueError("Missing MACsec channels")
        return result
