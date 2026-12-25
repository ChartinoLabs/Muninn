"""Parse IOS-XE VLAN mappings for a single interface."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._switching import data_lines
from muninn.parsers.iosxe.show_vlan_mapping import (
    _HEADER,
    VlanTranslation,
    _add_translation,
)
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interface_vlan_mapping import (
        ShowInterfaceVlanMappingResultWithNulls,
    )


class ShowInterfaceVlanMappingResult(TypedDict):
    """Translations keyed by the VLAN on the wire."""

    mappings: dict[VlanId, VlanTranslation]


@register(
    OS.CISCO_IOSXE,
    rf"show interface (?P<interface>{INTERFACE_ARGUMENT}) vlan mapping",
    doc_template="show interface <interface> vlan mapping",
)
class ShowInterfaceVlanMappingParser(
    BaseParser[
        ShowInterfaceVlanMappingResult, "ShowInterfaceVlanMappingResultWithNulls"
    ]
):
    """Parse the translation table printed without an interface heading."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.SWITCHING, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceVlanMappingResult:
        """Read each mapping in the single table."""
        lines = data_lines(output)
        if not lines or " ".join(lines[0].split()) != _HEADER:
            raise ValueError(f"Expected VLAN mapping heading: {lines[:1]}")
        mappings: dict[str, VlanTranslation] = {}
        for i, line in enumerate(lines[1:]):
            if i == 0 and re.fullmatch(r"-{3,}\s+-{3,}\s+-{3,}", line):
                continue
            # Keep the two-word placeholder in one cell without moving the next column.
            _add_translation(re.sub(r"(?i)\bnot set\b", "unknown", line), mappings)
        if not mappings:
            raise ValueError("Missing VLAN mappings")
        return {"mappings": mappings}
