"""Parse IOS-XR `show lacp system-id`."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_lacp_system_id import (
        ShowLacpSystemIdResultWithNulls,
    )


class ShowLacpSystemIdResult(TypedDict):
    """LACP system identity."""

    priority: str
    mac_address: str


@register(OS.CISCO_IOSXR, "show lacp system-id")
class ShowLacpSystemIdParser(
    BaseParser[ShowLacpSystemIdResult, "ShowLacpSystemIdResultWithNulls"]
):
    """Parse show lacp system-id."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowLacpSystemIdResult:
        """Extract lacp system-id data."""
        for raw in output.splitlines():
            if raw.strip().startswith("0x"):
                priority, mac = raw.split()
                if not re.fullmatch(r"0x[\da-fA-F]+", priority) or not re.fullmatch(
                    r"(?:[\da-fA-F]{2}-){5}[\da-fA-F]{2}", mac
                ):
                    raise ValueError("Invalid LACP system ID")
                return {"priority": priority, "mac_address": mac}
        raise ValueError("Missing LACP system ID")
