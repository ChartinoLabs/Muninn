"""Parse IOS-XE 'show switch stack-bandwidth' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset, output_lines
from muninn.registry import register
from muninn.schema import SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_switch_stack_bandwidth import (
        ShowSwitchStackBandwidthResultWithNulls,
    )


class SwitchEntry(TypedDict):
    """Stack bandwidth and state of one member."""

    is_active: bool
    role: str
    bandwidth_gbps: NotRequired[int]
    state: NotRequired[str]


class ShowSwitchStackBandwidthResult(TypedDict):
    """Stack bandwidth by switch number."""

    switches: dict[SwitchNumber, SwitchEntry]


_ROW = re.compile(r"(\*?)(\d+)\s+(\S+)(?:\s{1,8}(\S+))?(?:\s+(.+))?")


@register(OS.CISCO_IOSXE, "show switch stack-bandwidth")
class ShowSwitchStackBandwidthParser(
    BaseParser[
        ShowSwitchStackBandwidthResult, "ShowSwitchStackBandwidthResultWithNulls"
    ]
):
    """Parse 'show switch stack-bandwidth' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowSwitchStackBandwidthResult:
        """Read member rows without a table header."""
        switches: dict[str, SwitchEntry] = {}
        for raw in output_lines(output, r"switch stack-bandwidth"):
            line = raw.strip()
            match = _ROW.fullmatch(line)
            if not match or match[2] in switches:
                raise ValueError(f"Invalid or duplicate bandwidth row: {line}")
            marker, number, role, bandwidth, state = match.groups()
            entry = SwitchEntry(is_active=bool(marker), role=role)
            if not bandwidth and not state:
                raise ValueError(f"Missing bandwidth and state: {line}")
            if state and not is_unset(state):
                entry["state"] = state
            if speed := re.fullmatch(r"(\d+)G", bandwidth or ""):
                entry["bandwidth_gbps"] = int(speed[1])
            elif bandwidth and not is_unset(bandwidth):
                raise ValueError(f"Invalid bandwidth: {line}")
            switches[number] = entry
        if not switches:
            raise ValueError("No switch bandwidth entries")
        return {"switches": switches}
