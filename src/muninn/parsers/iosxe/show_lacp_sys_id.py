"""Parse IOS-XE show lacp sys-id."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines
from ._mpls import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lacp_sys_id import ShowLacpSysIdResultWithNulls


class ShowLacpSysIdResult(TypedDict):
    """LACP system priority and MAC address."""

    system_priority: NotRequired[int]
    system_mac: str


@register(OS.CISCO_IOSXE, "show lacp sys-id")
class ShowLacpSysIdParser(
    BaseParser[ShowLacpSysIdResult, "ShowLacpSysIdResultWithNulls"]
):
    """Parse show lacp sys-id."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowLacpSysIdResult:
        """Read the two components of the system ID."""
        line = "\n".join(cli_lines(output))
        match = re.fullmatch(rf"{NUMBER},\s*({MAC_ADDRESS})", line)
        if not match:
            raise ValueError(f"Invalid LACP system ID: {line}")
        result = ShowLacpSysIdResult(system_mac=match[2])
        if match[1]:
            result["system_priority"] = int(match[1])
        return result
