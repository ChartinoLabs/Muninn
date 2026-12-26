"""Parse IOS-XR show platform summary location all."""

from typing import TYPE_CHECKING, ClassVar, Required, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import NodeLocation
from muninn.tags import ParserTag

from ._cli_lines import Lines, check_new, fields, without_prompt

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_platform_summary_location_all import (
        ShowPlatformSummaryLocationAllResultWithNulls,
    )


class PlatformNode(TypedDict, total=False):
    """Card identity, reset history, configuration, and power."""

    slot: Required[int]
    pid: str
    card_type: str
    vid: str
    serial_number: str
    oper_state: str
    last_reset_reason: str
    last_reset_process: str
    last_reset_time: str
    power: str
    bootup: str
    monitoring: str
    rommon_version: str
    ios_sw_version: str
    main_power_state: str
    estimated_power_watts: int
    faults: str


ShowPlatformSummaryLocationAllResult = dict[NodeLocation, PlatformNode]

_FIELDS = (
    r"PID\s*:\s*(?P<pid>\S+)",
    r"Card Type\s*:\s*(?P<card_type>.+)",
    r"VID/SN\s*:\s*(?P<vid>\S+)\s+/\s+(?P<serial_number>\S+)",
    r"Oper State\s*:\s*(?P<oper_state>.+)",
    r"Last Reset\s*:\s*(?P<last_reset_reason>.+?)"
    r"(?:\s+Process:\s*(?P<last_reset_process>\S+))?",
    r":\s*(?P<last_reset_time>.+)",
    r"Configuration\s*:\s*Power is (?P<power>.+)",
    r"Bootup (?P<bootup>.+?)\.",
    r"Monitoring (?P<monitoring>.+)",
    r"Rommon Ver\s*:\s*Version (?P<rommon_version>.+)",
    r"IOS SW Ver\s*:\s*(?P<ios_sw_version>.+)",
    r"Main Power\s*:\s*Power state (?P<main_power_state>.+?)\. "
    r"Estimate power (?P<n_estimated_power_watts>\S+) Watts of power required\.",
    r"Faults\s*:\s*(?P<faults>.+)",
)


@register(OS.CISCO_IOSXR, "show platform summary location all")
class ShowPlatformSummaryLocationAllParser(
    BaseParser[
        ShowPlatformSummaryLocationAllResult,
        "ShowPlatformSummaryLocationAllResultWithNulls",
    ]
):
    """Parse show platform summary location all."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSummaryLocationAllResult:
        """Read show platform summary location all output."""
        lines = Lines(without_prompt(output))
        nodes: ShowPlatformSummaryLocationAllResult = {}
        lines.require(r"-+")
        while lines.line:
            node = lines.require(r"Platform Node\s*:\s*(\S+)\s+\(slot (\d+)\)")
            check_new(nodes, node[1], node[0])
            entry = PlatformNode(slot=int(node[2]))
            while lines.line and not lines.take(r"-+"):
                row = lines.require(".+")[0]
                if not fields(entry, row, _FIELDS):
                    raise ValueError(row)
            nodes[node[1]] = entry
        if not nodes:
            raise ValueError("No platform nodes")
        return nodes
