"""Parser for 'show platform' command on Cisco IOS-XR."""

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
    from muninn.nulls.cisco_iosxr.show_platform import ShowPlatformResultWithNulls


class ShowPlatformNodeEntry(TypedDict):
    """Schema for a single node entry in 'show platform' output."""

    type: str
    plim: NotRequired[str]
    state: str
    config_state: NotRequired[str]


# Dict keyed by node name (e.g. '0/RSP0/CPU0') -> node details.
ShowPlatformResult = dict[NodeLocation, ShowPlatformNodeEntry]


@register(OS.CISCO_IOSXR, "show platform")
class ShowPlatformParser(BaseParser[ShowPlatformResult, "ShowPlatformResultWithNulls"]):
    """Parser for 'show platform' command on Cisco IOS-XR.

    Parses the tabular output of node/slot inventory with type, state,
    and optional config state information.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    # Match lines like:
    # 0/RSP0/CPU0     A9K-RSP440-TR(Active)     IOS XR RUN       PWR,NSHUT,MON
    # 0/FT0/SP        ASR-9010-FAN-V2           READY
    _NODE_LINE = re.compile(
        r"^(?P<node>\d+\S+)"
        r"\s+"
        r"(?P<type>\S+)"
        r"\s+"
        r"(?P<state>.+?)"
        r"(?:\s{2,}(?P<config_state>\S+.*))?$"
    )

    @staticmethod
    def _build_entry(match: dict[str, str]) -> ShowPlatformNodeEntry:
        entry = ShowPlatformNodeEntry(type=match["type"], state=match["state"].strip())
        if (config := match["config_state"]) and (
            "plim" not in match or not placeholder(config)
        ):
            entry["config_state"] = config.strip()
        plim = match.get("plim")
        if plim and not placeholder(plim):
            entry["plim"] = plim
        return entry

    @classmethod
    def parse(cls, output: str) -> ShowPlatformResult:
        """Parse 'show platform' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from command.

        Returns:
            Dict keyed by node name with type, state, and config_state.

        Raises:
            ValueError: If no platform entries are found.
        """
        result: ShowPlatformResult = {}
        for match in platform_rows(output, cls._NODE_LINE):
            result[match["node"]] = cls._build_entry(match)

        if not result:
            msg = "No platform entries found in output"
            raise ValueError(msg)

        return result
