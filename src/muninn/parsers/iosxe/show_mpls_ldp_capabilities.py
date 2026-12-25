"""Parse IOS-XE show mpls ldp capabilities."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._mpls import NUMBER, MplsLines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_ldp_capabilities import (
        ShowMplsLdpCapabilitiesResultWithNulls,
    )


CapabilityType = Annotated[str, SchemaDoc("Hexadecimal LDP capability type.")]


class Capability(TypedDict):
    """Description and advertised version of a capability."""

    description: str
    major_version: NotRequired[int]
    minor_version: NotRequired[int]


ShowMplsLdpCapabilitiesResult = dict[CapabilityType, Capability]
_CAPABILITY = (
    r"\[(.+?) \((?:type )?(0x[\da-fA-F]+)\)"
    rf"(?: MajVer {NUMBER} MinVer {NUMBER})?\]"
)


@register(OS.CISCO_IOSXE, "show mpls ldp capabilities all")
@register(OS.CISCO_IOSXE, "show mpls ldp capabilities")
class ShowMplsLdpCapabilitiesParser(
    BaseParser[ShowMplsLdpCapabilitiesResult, "ShowMplsLdpCapabilitiesResultWithNulls"]
):
    """Parse LDP capability descriptions and versions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsLdpCapabilitiesResult:
        """Read LDP capability descriptions and versions."""
        lines = MplsLines(output)
        lines.take(r"LDP Capabilities - \[<description> \(<type>\)\]")
        lines.take(SEPARATOR_DASH)
        result: ShowMplsLdpCapabilitiesResult = {}
        while lines.line:
            row = lines.take(_CAPABILITY)
            if row[2] in result:
                raise ValueError(f"Duplicate LDP capability: {row[0]}")
            entry = Capability(description=row[1])
            if row[3]:
                entry["major_version"] = int(row[3])
            if row[4]:
                entry["minor_version"] = int(row[4])
            result[row[2]] = entry
        if not result:
            raise ValueError("No LDP capabilities")
        return result
