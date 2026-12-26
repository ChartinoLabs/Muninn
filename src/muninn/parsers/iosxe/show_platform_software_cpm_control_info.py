"""Parse IOS-XE CPM control interface information."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import CELL, add, is_placeholder
from muninn.parsers.iosxe._security import Lines, table_fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_cpm_control_info import (
        ShowPlatformSoftwareCpmControlInfoResultWithNulls,
    )


InterfaceId = Annotated[
    str, SchemaDoc("Interface ID in decimal or hexadecimal notation.")
]


class ControlPort(TypedDict, total=False):
    """EtherChannel membership and port attributes."""

    ec_if_id: str
    system_port: int
    if_type: str
    preferred_link: str


class ShowPlatformSoftwareCpmControlInfoResult(TypedDict):
    """Control interface and ports by interface ID."""

    system_port: NotRequired[int]
    control_interface: NotRequired[str]
    interfaces: dict[InterfaceId, ControlPort]


_ID = r"(?:0x[\da-fA-F]+|\d+)"


def _header(lines: Lines) -> tuple[str, str, str]:
    if lines.take("CPM Control Info Table Entries"):
        lines.expect(r"System Port\s+Control Interface")
        lines.expect(r"-+\s+-+")
        control = lines.expect(rf"({NUMBER})(?:\s+({CELL}))?")
        heading = lines.expect(
            r"If Id\s+Ec If Id\s+System Port\s+If Type(\s+Preferred Link)?"
        )
        lines.expect(r"-+(?:\s+-+){3,4}")
        return control[1], control[2] or "", re.sub(r"(?<=\S) (?=\S)", "_", heading[0])

    port = lines.expect(rf"System port: ({NUMBER})")
    interface = lines.expect(rf"SVL Control Interface: ({CELL})")
    heading = lines.expect(r"if_id\s+ec_if_id\s+system_port\s+if_type")
    lines.expect(r"=+(?:\s+=+){3}")
    return port[1], interface[1], heading[0]


def _port(row: re.Match[str], preferred: bool) -> ControlPort:
    entry = ControlPort()
    if not is_placeholder(row[2]):
        entry["ec_if_id"] = row[2]
    if not is_placeholder(row[3]):
        entry["system_port"] = int(row[3])
    if not is_placeholder(row[4]):
        entry["if_type"] = row[4]
    if preferred and not is_placeholder(row[5]):
        entry["preferred_link"] = row[5]
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show platform software cpm switch (?P<switch>\S+) b0 control-info",
    doc_template="show platform software cpm switch <switch> b0 control-info",
)
class ShowPlatformSoftwareCpmControlInfoParser(
    BaseParser[
        ShowPlatformSoftwareCpmControlInfoResult,
        "ShowPlatformSoftwareCpmControlInfoResultWithNulls",
    ]
):
    """Read CPM control interface information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareCpmControlInfoResult:
        """Parse CPM control interface information."""
        lines = Lines(output, r"show platform software cpm switch \S+ b0 control-info")
        port, interface, heading = _header(lines)
        preferred = "Preferred_Link" in heading
        result = ShowPlatformSoftwareCpmControlInfoResult(interfaces={})
        if not is_placeholder(port):
            result["system_port"] = int(port)
        if not is_placeholder(interface):
            result["control_interface"] = canonical_interface_name(
                interface, os=OS.CISCO_IOSXE
            )
        pattern = rf"({_ID})\s+({_ID}|{PLACEHOLDER})\s+({NUMBER})\s+({CELL})"
        if preferred:
            pattern += rf"\s+({CELL})"
        while lines.rows:
            line = lines.rows.popleft()
            values = table_fields(line, heading)
            row = re.fullmatch(pattern, " ".join(value or "-" for value in values))
            if not row:
                raise ValueError(f"Invalid control interface row: {line}")
            add(result["interfaces"], row[1], _port(row, preferred), line)
        if not result["interfaces"]:
            raise ValueError("Missing control interface rows")
        return result
