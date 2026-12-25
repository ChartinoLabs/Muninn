"""Parse IOS-XE show eee capabilities interface output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._switching import reported
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_eee_capabilities_interface import (
        ShowEeeCapabilitiesInterfaceResultWithNulls,
    )


class Capabilities(TypedDict, total=False):
    """Local and link partner EEE capabilities."""

    eee: str
    link_partner: str
    asic: str
    interface: str


class ShowEeeCapabilitiesInterfaceResult(TypedDict):
    """Energy Efficient Ethernet capabilities by port."""

    interfaces: dict[InterfaceName, Capabilities]


@register(
    OS.CISCO_IOSXE,
    rf"show eee capabilities interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show eee capabilities interface <interface>",
)
class ShowEeeCapabilitiesInterfaceParser(
    BaseParser[
        ShowEeeCapabilitiesInterfaceResult,
        "ShowEeeCapabilitiesInterfaceResultWithNulls",
    ]
):
    """Parse show eee capabilities interface on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowEeeCapabilitiesInterfaceResult:
        """Separate the slash-delimited ASIC and interface capabilities."""
        lines = Lines("\n".join(cli_lines(output)))
        name = canonical_interface_name(
            lines.expect(INTERFACE_NAME)[0], os=OS.CISCO_IOSXE
        )
        entry = Capabilities()
        if eee := lines.value(r"EEE\(efficient-ethernet\):\s*(.+)"):
            entry["eee"] = eee
        if partner := lines.value(r"Link Partner\s*:\s*(.+)"):
            entry["link_partner"] = partner
        if pair := lines.take(r"ASIC/Interface\s*:\s*((?i:N/A)|[^/]*)/(.*)"):
            if reported(pair[1].strip()):
                entry["asic"] = pair[1].strip()
            if reported(pair[2].strip()):
                entry["interface"] = pair[2].strip()
        lines.finish()
        if not entry:
            raise ValueError("No EEE capabilities found")
        return {"interfaces": {name: entry}}
