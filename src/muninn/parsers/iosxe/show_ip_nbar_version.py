"""Parse IOS-XE show ip nbar version output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._command_output import command_body
from ._fields import read_fields
from ._nbar import PackName, PackVersion, ProtocolPack, protocol_packs

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_nbar_version import ShowIpNbarVersionResultWithNulls


class ShowIpNbarVersionResult(TypedDict):
    """NBAR software and loaded protocol packs by name and version."""

    software_version: NotRequired[str]
    minimum_backward_compatible_version: NotRequired[str]
    change_id: NotRequired[str]
    protocol_packs: NotRequired[dict[PackName, dict[PackVersion, ProtocolPack]]]


_LABELS = {
    "NBAR software version": "software_version",
    "NBAR minimum backward compatible version": "minimum_backward_compatible_version",
    "NBAR change ID": "change_id",
}


@register(OS.CISCO_IOSXE, "show ip nbar version")
class ShowIpNbarVersionParser(
    BaseParser[ShowIpNbarVersionResult, "ShowIpNbarVersionResultWithNulls"]
):
    """Parse show ip nbar version."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> ShowIpNbarVersionResult:
        """Extract the reported values."""
        output = command_body(output, r"show ip nbar version")
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        start = next(
            (i for i, line in enumerate(lines) if line.startswith("Name:")), len(lines)
        )
        header = [line for line in lines[:start] if line != "Loaded Protocol Pack(s):"]
        fields = read_fields(header, _LABELS, set(), strict=True)
        if not fields:
            raise ValueError("Missing NBAR version information")
        result = cast(ShowIpNbarVersionResult, fields)
        if start < len(lines):
            result["protocol_packs"] = protocol_packs(lines[start:])
        return result
