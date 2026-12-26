"""Parse show wireless fabric vnid mapping on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wireless_fabric import NetworkName, VnidMapping, mappings
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_fabric_vnid_mapping import (
        ShowWirelessFabricVnidMappingResultWithNulls,
    )


class ShowWirelessFabricVnidMappingResult(TypedDict):
    """VNID mappings keyed by network name."""

    fabric_vnid_mapping: dict[NetworkName, VnidMapping]


@register(OS.CISCO_IOSXE, "show wireless fabric vnid mapping")
class ShowWirelessFabricVnidMappingParser(
    BaseParser[
        ShowWirelessFabricVnidMappingResult,
        "ShowWirelessFabricVnidMappingResultWithNulls",
    ]
):
    """Parse show wireless fabric vnid mapping."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWirelessFabricVnidMappingResult:
        """Read the CLI output."""
        return ShowWirelessFabricVnidMappingResult(
            fabric_vnid_mapping=mappings(Lines(output, cls.command))
        )
