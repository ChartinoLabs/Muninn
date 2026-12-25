"""Parse IOS-XE show fcs-threshold output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._switching import interface_key, reported
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_fcs_threshold import ShowFcsThresholdResultWithNulls


class Threshold(TypedDict):
    """FCS threshold on a port."""

    fcs_threshold: NotRequired[int]


class ShowFcsThresholdResult(TypedDict):
    """FCS thresholds by interface."""

    interfaces: dict[InterfaceName, Threshold]


@register(OS.CISCO_IOSXE, "show fcs-threshold")
class ShowFcsThresholdParser(
    BaseParser[ShowFcsThresholdResult, "ShowFcsThresholdResultWithNulls"]
):
    """Parse show fcs-threshold on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowFcsThresholdResult:
        """Read the two columns without a heading."""
        interfaces: dict[str, Threshold] = {}
        rows = cli_lines(output)
        for i, line in enumerate(rows):
            if (
                re.fullmatch(INTERFACE_NAME, line)
                and i + 1 < len(rows)
                and rows[i + 1].isdecimal()
            ):
                rows[i + 1] = f"{line} {rows[i + 1]}"
                continue
            match = re.fullmatch(rf"({INTERFACE_NAME})(?:\s+(.+))?", line)
            if not match or (reported(match[2] or "") and not match[2].isdecimal()):
                raise ValueError(f"Invalid FCS threshold: {line}")
            name = interface_key(match, interfaces)
            entry = Threshold()
            if reported(match[2] or ""):
                entry["fcs_threshold"] = int(match[2])
            interfaces[name] = entry
        if not interfaces:
            raise ValueError("Missing FCS thresholds")
        return {"interfaces": interfaces}
