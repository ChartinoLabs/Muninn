"""Parse IOS-XE show ip pim mdt receive."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._multicast import content_lines, table_rows, unset
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import GroupAddress, SourceAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_pim_mdt_receive import (
        ShowIpPimMdtReceiveResultWithNulls,
    )


class Timers(TypedDict, total=False):
    """Data MDT receive timers."""

    uptime: str
    expires: str


class ShowIpPimMdtReceiveResult(TypedDict):
    """Receive timers by data MDT group and source."""

    data_mdt_groups: dict[GroupAddress, dict[SourceAddress, Timers]]


@register(OS.CISCO_IOSXE, "show ip pim mdt receive")
class ShowIpPimMdtReceiveParser(
    BaseParser[ShowIpPimMdtReceiveResult, "ShowIpPimMdtReceiveResultWithNulls"]
):
    """Parse show ip pim mdt receive."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpPimMdtReceiveResult:
        """Read the two timers following each bracketed group and source."""
        groups: dict[str, dict[str, Timers]] = {}
        for line in table_rows(content_lines(output), "Data MDT group:"):
            match = re.fullmatch(
                rf"\[({IPV4_ADDRESS})\s*:\s*({IPV4_ADDRESS})\]\s+"
                r"((?i:n/a|not set)|[^/\s]+)/((?i:n/a|not set)|[^/\s]+)",
                line,
            )
            if not match:
                raise ValueError(f"Invalid MDT receive row: {line}")
            group, source, uptime, expires = match.groups()
            entry = Timers()
            if not unset(uptime):
                entry["uptime"] = uptime
            if not unset(expires):
                entry["expires"] = expires
            add(groups.setdefault(group, {}), source, entry, line)
        return {"data_mdt_groups": groups}
