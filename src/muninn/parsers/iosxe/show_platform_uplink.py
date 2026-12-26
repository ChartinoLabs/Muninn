"""Parse IOS-XE 'show platform uplink' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH_SPACE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, is_placeholder
from ._security import Lines, report_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_uplink import (
        ShowPlatformUplinkResultWithNulls,
    )


class UplinkEntry(TypedDict):
    """Status of one uplink port."""

    status: NotRequired[str]


class ShowPlatformUplinkResult(TypedDict):
    """Uplinks by interface name."""

    uplink_ports: dict[InterfaceName, UplinkEntry]


@register(OS.CISCO_IOSXE, "show platform uplink")
class ShowPlatformUplinkParser(
    BaseParser[ShowPlatformUplinkResult, "ShowPlatformUplinkResultWithNulls"]
):
    """Parse 'show platform uplink' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformUplinkResult:
        """Read the uplink port table."""
        rows = report_rows(output, "show platform uplink")
        lines = Lines.from_rows([row.rstrip() for row in rows])
        lines.expect(r"\s*Uplink port\s+Status")
        lines.expect(SEPARATOR_DASH_SPACE)
        ports: dict[str, UplinkEntry] = {}
        while lines.rows:
            row = lines.expect(rf"\s*({INTERFACE_NAME})(?:\s+(.+))?")
            status = row[2]
            if not status and re.fullmatch(r"\s{2,}\S+", lines.next_line):
                status = lines.rows.popleft().strip()
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            entry = UplinkEntry()
            if status and not is_placeholder(status):
                entry["status"] = status
            add(ports, name, entry, row[0])
        if not ports:
            raise ValueError("Missing uplink ports")
        return {"uplink_ports": ports}
