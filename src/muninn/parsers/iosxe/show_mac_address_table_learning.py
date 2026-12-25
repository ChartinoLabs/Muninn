"""Parse IOS-XE show mac address-table learning."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._mac_address_table import unset
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mac_address_table_learning import (
        ShowMacAddressTableLearningResultWithNulls,
    )


class ShowMacAddressTableLearningResult(TypedDict):
    """Learning state and the VLANs or ranges it applies to."""

    learning_state: NotRequired[str]
    vlans: NotRequired[list[str]]


@register(OS.CISCO_IOSXE, "show mac address-table learning")
class ShowMacAddressTableLearningParser(
    BaseParser[
        ShowMacAddressTableLearningResult, "ShowMacAddressTableLearningResultWithNulls"
    ]
):
    """Parse MAC address learning status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacAddressTableLearningResult:
        """Keep individual VLANs and compact ranges as printed."""
        line = re.sub(r",\s*\n\s*", ",", command_body(output, cls.command).strip())
        match = re.fullmatch(r"Learning (.+) on vlans:[ \t]*(.*)", line)
        if not match:
            raise ValueError(f"Invalid MAC learning status: {line}")
        result = ShowMacAddressTableLearningResult()
        if not unset(match[2]):
            vlans = [item.strip() for item in match[2].split(",")]
            if not all(re.fullmatch(r"\d+(?:-\d+)?", item) for item in vlans):
                raise ValueError(f"Invalid MAC learning VLAN list: {line}")
            if len(set(vlans)) != len(vlans):
                raise ValueError(f"Duplicate MAC learning VLAN: {line}")
            result["vlans"] = vlans
        if not unset(match[1]):
            result["learning_state"] = match[1]
        if not result:
            raise ValueError(f"Missing MAC learning status: {line}")
        return result
