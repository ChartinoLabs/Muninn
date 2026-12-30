"""Parse IOS-XE 'show vlan dot1q tag native' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._switching import interface_key, reported, table_rows
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vlan_dot1q_tag_native import (
        ShowVlanDot1qTagNativeResultWithNulls,
    )


_HEADINGS = (
    "Per Port Native Vlan Tagging State",
    "Port Operational Native VLAN",
    "Mode Tagging State",
)
_GLOBAL = re.compile(
    r"^\s*dot1q native vlan tagging is (\S+)(?: globally)?[ \t\r]*$", re.I | re.M
)
_ROW = re.compile(rf"({INTERFACE_NAME})(?:\s+(\S+))?(?:\s+(\S+))?")


class NativeVlanTagging(TypedDict):
    """Operational mode and native VLAN tagging state of one port."""

    operational_mode: NotRequired[str]
    tagging_state: NotRequired[str]


class ShowVlanDot1qTagNativeResult(TypedDict):
    """Parsed 'show vlan dot1q tag native' output."""

    native_vlan_tagging: NotRequired[str]
    interfaces: NotRequired[dict[InterfaceName, NativeVlanTagging]]


@register(OS.CISCO_IOSXE, "show vlan dot1q tag native")
class ShowVlanDot1qTagNativeParser(
    BaseParser[ShowVlanDot1qTagNativeResult, "ShowVlanDot1qTagNativeResultWithNulls"]
):
    """Parse 'show vlan dot1q tag native' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlanDot1qTagNativeResult:
        """Read the global setting and the per-port native VLAN tagging states."""
        result = ShowVlanDot1qTagNativeResult()
        if match := _GLOBAL.search(output):
            result["native_vlan_tagging"] = match[1]
            output = output[: match.start()] + output[match.end() :]
        interfaces: dict[str, NativeVlanTagging] = {}
        for match in table_rows(output, _HEADINGS, _ROW):
            name = interface_key(match, interfaces)
            entry = NativeVlanTagging()
            _, mode, state = match.groups("")
            if not state and match.start(2) >= 32:
                mode, state = "", mode
            if reported(mode):
                entry["operational_mode"] = mode
            if reported(state):
                entry["tagging_state"] = state
            interfaces[name] = entry
        if interfaces:
            result["interfaces"] = interfaces
        if not result:
            raise ValueError("No native VLAN tagging states found")
        return result
