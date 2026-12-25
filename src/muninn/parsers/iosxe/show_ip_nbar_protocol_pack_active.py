"""Parse IOS-XE show ip nbar protocol-pack active output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._command_output import command_body
from ._nbar import PackName, PackVersion, ProtocolPack, protocol_packs

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_nbar_protocol_pack_active import (
        ShowIpNbarProtocolPackActiveResultWithNulls,
    )


class ShowIpNbarProtocolPackActiveResult(TypedDict):
    """Active protocol packs by name and version."""

    protocol_packs: dict[PackName, dict[PackVersion, ProtocolPack]]


@register(OS.CISCO_IOSXE, "show ip nbar protocol-pack active")
class ShowIpNbarProtocolPackActiveParser(
    BaseParser[
        ShowIpNbarProtocolPackActiveResult,
        "ShowIpNbarProtocolPackActiveResultWithNulls",
    ]
):
    """Parse show ip nbar protocol-pack active."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> ShowIpNbarProtocolPackActiveResult:
        """Extract the reported values."""
        output = command_body(output, r"show ip nbar protocol-pack active")
        heading, *lines = output.strip().splitlines()
        if heading.strip() != "Active Protocol Pack:":
            raise ValueError(f"Invalid protocol pack heading: {heading}")
        return {
            "protocol_packs": protocol_packs([s.strip() for s in lines if s.strip()])
        }
