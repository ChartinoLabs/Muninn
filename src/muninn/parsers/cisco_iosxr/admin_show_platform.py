"""Parser for 'admin show platform' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import placeholder
from muninn.parsers.cisco_iosxr._system_tables import platform_rows
from muninn.registry import register
from muninn.schema import NodeLocation
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.admin_show_platform import (
        AdminShowPlatformResultWithNulls,
    )


# Sentinel values that mean "no value" and should be omitted from output.
_NA_SENTINELS = frozenset({"N/A", "n/a", "NA"})


class AdminShowPlatformEntry(TypedDict):
    """Schema for a single node entry in 'admin show platform' output."""

    type: str
    plim: NotRequired[str]
    state: NotRequired[str]
    hw_state: NotRequired[str]
    sw_state: NotRequired[str]
    config_state: NotRequired[str]


AdminShowPlatformResult = dict[NodeLocation, AdminShowPlatformEntry]


@register(OS.CISCO_IOSXR, "admin show platform")
class AdminShowPlatformParser(
    BaseParser[AdminShowPlatformResult, "AdminShowPlatformResultWithNulls"]
):
    """Parser for 'admin show platform' on Cisco IOS-XR.

    Returns a dict keyed by node location (e.g. '0/0', '0/RP0').
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    _NODE_LINE = re.compile(
        r"^(?P<node>\S+)\s+"
        r"(?P<type>\S+)\s+"
        r"(?P<hw_state>\S+)\s+"
        r"(?P<sw_state>\S+)\s+"
        r"(?P<config_state>\S+)\s*$"
    )

    @classmethod
    def _build_entry(cls, match: dict[str, str]) -> AdminShowPlatformEntry:
        """Build a platform entry from a regex match, omitting N/A sentinels."""
        entry = AdminShowPlatformEntry(type=match["type"])
        if "plim" not in match or (
            match["config_state"] and not placeholder(match["config_state"])
        ):
            entry["config_state"] = match["config_state"]
        if "plim" in match:
            entry["state"] = match["state"]
            if match["plim"] and not placeholder(match["plim"]):
                entry["plim"] = match["plim"]
            return entry
        entry["hw_state"] = match["hw_state"]
        sw_state = match["sw_state"]
        if sw_state not in _NA_SENTINELS:
            entry["sw_state"] = sw_state
        return entry

    @classmethod
    def parse(cls, output: str) -> AdminShowPlatformResult:
        """Parse 'admin show platform' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from command.

        Returns:
            Dict keyed by node location with card type, HW/SW/config state.

        Raises:
            ValueError: If no platform entries are found.
        """
        result: AdminShowPlatformResult = {}
        for match in platform_rows(output, cls._NODE_LINE):
            result[match["node"]] = cls._build_entry(match)

        if not result:
            msg = "No platform entries found in output"
            raise ValueError(msg)

        return result
