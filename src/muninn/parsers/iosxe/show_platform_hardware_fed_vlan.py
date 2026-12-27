"""Parse IOS-XE FED hardware VLAN forwarding interfaces."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_ifm import interface_name
from muninn.parsers.iosxe._fields import add, cli_lines, counter_value
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_vlan import (
        ShowPlatformHardwareFedVlanResultWithNulls,
    )


class ShowPlatformHardwareFedVlanResult(TypedDict):
    """Tagging by forwarding interface and the optional VLAN flood list."""

    vlan_id: NotRequired[int]
    interfaces_in_forwarding_state: dict[InterfaceName, str]
    flood_list: NotRequired[list[str]]


def _forwarding(line: str) -> dict[str, str]:
    interfaces: dict[str, str] = {}
    match = re.fullmatch(r"Interfaces in forwarding state:\s*:\s*(.+)", line)
    if not match:
        raise ValueError(f"Invalid forwarding list: {line}")
    for item in match[1].split(","):
        if not (pair := re.fullmatch(r"([^\s()]+)\(([^()]+)\)", item.strip())):
            raise ValueError(f"Invalid forwarding interface: {line}")
        add(interfaces, interface_name(pair[1]), pair[2], line)
    return interfaces


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed (?P<mode>active|standby) vlan (?P<num>\d+) ingress",
    doc_template="show platform hardware fed <mode> vlan <num> ingress",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) vlan (?P<num>\d+) ingress",
    doc_template="show platform hardware fed switch <switch> vlan <num> ingress",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) vlan (?P<num>\d+) egress",
    doc_template="show platform hardware fed switch <switch> vlan <num> egress",
)
class ShowPlatformHardwareFedVlanParser(
    BaseParser[
        ShowPlatformHardwareFedVlanResult, "ShowPlatformHardwareFedVlanResultWithNulls"
    ]
):
    """Read FED hardware VLAN forwarding interfaces."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareFedVlanResult:
        """Parse hardware VLAN forwarding interfaces."""
        rows = cli_lines(re.sub(r",\s*\n\s*", ", ", output))
        if rows and rows[0] == "VLAN STP State in hardware":
            rows.pop(0)
        if len(rows) not in (2, 3) or not (
            match := re.fullmatch(r"vlan id is::\s*(.*)", rows[0])
        ):
            raise ValueError(f"Invalid hardware VLAN output: {rows}")
        result = ShowPlatformHardwareFedVlanResult(
            interfaces_in_forwarding_state=_forwarding(rows[1])
        )
        if (vlan := counter_value(match[1], rows[0])) is not None:
            result["vlan_id"] = vlan
        if len(rows) == 3:
            flood = re.fullmatch(
                r"flood list:\s*:\s*([^\s,]+(?:,\s*[^\s,]+)*)", rows[2]
            )
            if not flood:
                raise ValueError(f"Invalid flood list: {rows[2]}")
            result["flood_list"] = [
                interface_name(n.strip()) for n in flood[1].split(",")
            ]
        return result
