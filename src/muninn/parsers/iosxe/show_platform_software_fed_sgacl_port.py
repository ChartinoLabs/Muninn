"""Parse IOS-XE FED SGACL port enforcement and trust."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_access import (
    column_rows,
    fed_lines,
    heading,
    values,
)
from muninn.parsers.iosxe._fields import CELL, add
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_sgacl_port import (
        ShowPlatformSoftwareFedSgaclPortResultWithNulls,
    )


class Port(TypedDict, total=False):
    """Security group tag and platform-specific enforcement details."""

    status: str
    enforcement: str
    port_sgt: int
    trust: bool
    propagate: bool
    ingress_cache: bool
    egress_cache: bool
    interface_state: str


class ShowPlatformSoftwareFedSgaclPortResult(TypedDict):
    """SGACL settings by port."""

    ports: dict[InterfaceName, Port]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) sgacl port",
    doc_template="show platform software fed <mode> sgacl port",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) sgacl port",
    doc_template="show platform software fed switch <switch> sgacl port",
)
class ShowPlatformSoftwareFedSgaclPortParser(
    BaseParser[
        ShowPlatformSoftwareFedSgaclPortResult,
        "ShowPlatformSoftwareFedSgaclPortResultWithNulls",
    ]
):
    """Parse FED SGACL port enforcement and trust."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.ACL, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSgaclPortResult:
        """Read SGACL port enforcement and trust."""
        lines = fed_lines(output)
        if re.match(r"Port\s+Status\b", lines.next_line):
            heading(
                lines, "Port Status Port-SGT Trust Propagate IngressCache EgressCache"
            )
            # The cache layout prints a wider port column than its header.
            starts = [0, 31, 42, 52, 59, 70, 82]
            state = "status"
            tail = rf"(?P<ingress_cache>{CELL})\s+(?P<egress_cache>{CELL})"
        else:
            starts = heading(
                lines, "Port Enforcement Port-SGT Trust Propagate Interface state"
            )
            state = "enforcement"
            tail = r"(?P<interface_state>.+)"
        pattern = (
            rf"({INTERFACE_NAME})(?:\s+|(?=[A-Za-z]))(?P<{state}>{CELL})\s+(?P<port_sgt>{NUMBER})"
            rf"\s+(?P<trust>{CELL})\s+(?P<propagate>{CELL})\s+{tail}"
        )
        ports: dict[str, Port] = {}
        flags = ("trust", "propagate", "ingress_cache", "egress_cache")
        for row in column_rows(lines, pattern, starts):
            interface = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            fields = values(row, "port_sgt", yes_no_fields=flags)
            add(ports, interface, cast(Port, fields), row[0])
        lines.finish()
        return {"ports": ports}
