"""Parse IOS-XE 'show switch stack-ring speed' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset, output_lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_switch_stack_ring_speed import (
        ShowSwitchStackRingSpeedResultWithNulls,
    )


class ShowSwitchStackRingSpeedResult(TypedDict):
    """Speed, configuration, and protocol of the stack ring."""

    speed_gbps: NotRequired[int]
    configuration: NotRequired[str]
    protocol: NotRequired[str]


@register(OS.CISCO_IOSXE, "show switch stack-ring speed")
class ShowSwitchStackRingSpeedParser(
    BaseParser[
        ShowSwitchStackRingSpeedResult, "ShowSwitchStackRingSpeedResultWithNulls"
    ]
):
    """Parse 'show switch stack-ring speed' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowSwitchStackRingSpeedResult:
        """Read the labeled ring properties."""
        result = ShowSwitchStackRingSpeedResult()
        seen: set[str] = set()
        for raw in output_lines(output, r"switch stack-ring speed"):
            line = raw.strip()
            match = re.fullmatch(
                r"Stack Ring (Speed|Configuration|Protocol)\s*:\s*(.+)", line
            )
            if not match or match[1] in seen:
                raise ValueError(f"Invalid or duplicate ring property: {line}")
            label, value = match.groups()
            seen.add(label)
            if is_unset(value):
                continue
            if label == "Configuration":
                result["configuration"] = value
            elif label == "Protocol":
                result["protocol"] = value
            elif speed := re.fullmatch(r"(\d+)G", value):
                result["speed_gbps"] = int(speed[1])
            else:
                raise ValueError(f"Invalid stack ring speed: {line}")
        if not result:
            raise ValueError("No stack ring properties")
        return result
