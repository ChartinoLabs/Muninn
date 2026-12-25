"""Parse IOS-XE show mac address-table aging-time."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._mac_address_table import number
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mac_address_table_aging_time import (
        ShowMacAddressTableAgingTimeResultWithNulls,
    )


class VlanAgingTime(TypedDict):
    """Aging time for one VLAN."""

    aging_time: NotRequired[int]


class ShowMacAddressTableAgingTimeResult(TypedDict):
    """Global and per-VLAN MAC address aging times."""

    global_aging_time: NotRequired[int]
    vlans: NotRequired[dict[VlanId, VlanAgingTime]]


def _add_vlan(vlans: dict[str, VlanAgingTime], line: str) -> None:
    match = re.fullmatch(r"(\d+)(?:\s+(.+))?", line)
    if not match or match[1] in vlans:
        raise ValueError(f"Invalid or duplicate VLAN aging time: {line}")
    entry = VlanAgingTime()
    if (time := number(match[2] or "", line)) is not None:
        entry["aging_time"] = time
    vlans[match[1]] = entry


@register(OS.CISCO_IOSXE, "show mac address-table aging-time")
class ShowMacAddressTableAgingTimeParser(
    BaseParser[
        ShowMacAddressTableAgingTimeResult,
        "ShowMacAddressTableAgingTimeResultWithNulls",
    ]
):
    """Parse MAC address aging times."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacAddressTableAgingTimeResult:
        """Read the global value and the VLAN table without inferring units."""
        result = ShowMacAddressTableAgingTimeResult()
        vlans: dict[str, VlanAgingTime] = {}
        seen_global = False
        for raw in command_body(output, cls.command).splitlines():
            line = raw.strip()
            if not line or SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            if line.split() == ["Vlan", "Aging", "Time"]:
                continue
            if match := re.fullmatch(r"Global Aging Time:\s*(.*)", line):
                if seen_global:
                    raise ValueError(f"Duplicate global aging time: {line}")
                seen_global = True
                if (time := number(match[1], line)) is not None:
                    result["global_aging_time"] = time
            else:
                _add_vlan(vlans, line)
        if vlans:
            result["vlans"] = vlans
        if not result:
            raise ValueError("No MAC aging times found")
        return result
