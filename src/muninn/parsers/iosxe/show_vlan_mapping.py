"""Parse IOS-XE 'show vlan mapping' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._switching import columns, data_lines, interface_key, reported
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vlan_mapping import ShowVlanMappingResultWithNulls


_TOTAL = re.compile(r"Total no of vlan mappings configured:\s*(.+)")
_INTERFACE = re.compile(rf"Interface ({INTERFACE_NAME}):")
_HEADER = "VLANs on wire Translated VLAN Operation"


class VlanTranslation(TypedDict):
    """Translation applied to a VLAN on the wire."""

    translated_vlan: NotRequired[int]
    operation: NotRequired[str]


class ShowVlanMappingResult(TypedDict):
    """Parsed 'show vlan mapping' output."""

    total_mappings: NotRequired[int]
    interfaces: dict[InterfaceName, dict[VlanId, VlanTranslation]]


def _add_translation(line: str, mappings: dict[str, VlanTranslation]) -> None:
    parts = line.split()
    wire, translated, operation = (
        parts if len(parts) == 3 else columns(line, (0, 33, 53))
    )
    if not wire.isdecimal() or wire in mappings:
        raise ValueError(f"Invalid or repeated VLAN mapping: {line}")
    entry = VlanTranslation()
    if reported(translated):
        if not translated.isdecimal():
            raise ValueError(f"Invalid translated VLAN: {line}")
        entry["translated_vlan"] = int(translated)
    if reported(operation):
        entry["operation"] = operation
    mappings[wire] = entry


@register(OS.CISCO_IOSXE, "show vlan mapping")
class ShowVlanMappingParser(
    BaseParser[ShowVlanMappingResult, "ShowVlanMappingResultWithNulls"]
):
    """Parse 'show vlan mapping' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlanMappingResult:
        """Group translations by interface and VLAN on the wire."""
        lines = data_lines(output)
        total = _TOTAL.fullmatch(lines[0]) if lines else None
        interfaces: dict[str, dict[str, VlanTranslation]] = {}
        current: dict[str, VlanTranslation] | None = None
        for line in lines[1:] if total else lines:
            if match := _INTERFACE.fullmatch(line):
                name = interface_key(match, interfaces)
                current = {}
                interfaces[name] = current
            elif " ".join(line.split()) == _HEADER or SEPARATOR_DASH_SPACE_RE.fullmatch(
                line
            ):
                continue
            elif current is not None:
                _add_translation(line, current)
            else:
                raise ValueError(f"Expected mapping interface: {line}")
        if not interfaces or not all(interfaces.values()):
            raise ValueError("Missing VLAN mappings")
        result = ShowVlanMappingResult(interfaces=interfaces)
        if total and reported(total[1]):
            if not total[1].isdecimal():
                raise ValueError(f"Invalid mapping count: {total[0]}")
            result["total_mappings"] = int(total[1])
        return result
