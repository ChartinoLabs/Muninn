"""Parse 'show wlan id <wlan-id> client stats' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import command_body
from ._fields import is_placeholder, named_blocks
from ._wireless_counters import wireless_counters
from .show_wlan_summary import WlanId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wlan_id_client_stats import (
        ShowWlanIdClientStatsResultWithNulls,
    )

ClientState = Annotated[str, SchemaDoc("Current WLAN client state.")]
DeleteReason = Annotated[str, SchemaDoc("Client deletion reason.")]


class WlanClientStats(TypedDict):
    """Client counts by current state and deletion reason."""

    profile_name: NotRequired[str]
    current_client_state_statistics: NotRequired[dict[ClientState, int]]
    total_client_delete_reasons: NotRequired[dict[DeleteReason, int]]


class ShowWlanIdClientStatsResult(TypedDict):
    """Client statistics keyed by the reported WLAN ID."""

    wlans: dict[WlanId, WlanClientStats]


_COMMAND = r"show wlan id (?P<wlan_id>\d+) client stats"
_PROFILE = re.compile(r"Wlan Profile Name:\s*(.*),\s*Wlan Id:\s*(\d+)")
_HEADING = re.compile(r"(Current client state statistics:|Total client delete reasons)")


@register(
    OS.CISCO_IOSXE,
    _COMMAND,
    doc_template="show wlan id <wlan-id> client stats",
)
class ShowWlanIdClientStatsParser(
    BaseParser[ShowWlanIdClientStatsResult, "ShowWlanIdClientStatsResultWithNulls"]
):
    """Read a WLAN profile and its client counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWlanIdClientStatsResult:
        """Separate current states from cumulative delete reasons."""
        lines = command_body(output, _COMMAND).splitlines()
        profile = _PROFILE.fullmatch(lines[0].strip())
        if not profile:
            raise ValueError(f"Invalid WLAN profile: {lines[0]}")
        stats = WlanClientStats()
        if not is_placeholder(name := profile[1].strip()):
            stats["profile_name"] = name
        for heading, rows in named_blocks(lines[1:], _HEADING).items():
            if not rows or not SEPARATOR_DASH_RE.fullmatch(rows[0]):
                raise ValueError(f"Invalid divider under {heading} {rows[:1]}")
            counts = wireless_counters(rows[1:])
            if heading == "Current client state statistics:":
                stats["current_client_state_statistics"] = counts
            else:
                stats["total_client_delete_reasons"] = counts
        return ShowWlanIdClientStatsResult(wlans={profile[2]: stats})
