"""Parse IOS-XE UDLD port settings, excluding the neighbor cache."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_udld import ShowUdldResultWithNulls


class UdldPort(TypedDict, total=False):
    """Port settings and state, including optional fast hello fields."""

    admin_mode: str
    operational_mode: str
    bidirectional_state: str
    operational_state: str
    message_interval_ms: int
    timeout_ms: int
    fast_hello_config: str
    fast_hello_interval_ms: int
    fast_hello_state: str


class ShowUdldResult(TypedDict):
    """UDLD ports by local name."""

    interfaces: dict[InterfaceName, UdldPort]


def _port(fields: dict[str, str]) -> UdldPort:
    port = UdldPort(
        admin_mode=fields["Port enable administrative configuration setting"],
        operational_mode=fields["Port enable operational state"],
        bidirectional_state=fields["Current bidirectional state"],
    )
    if value := fields.get("Current operational state"):
        port["operational_state"] = value
    if value := fields.get("Message interval"):
        port["message_interval_ms"] = int(value.removesuffix(" ms"))
    if value := fields.get("Time out interval"):
        port["timeout_ms"] = int(value.removesuffix(" ms"))
    if value := fields.get("Port fast-hello configuration setting"):
        port["fast_hello_config"] = value
    if value := fields.get("Port fast-hello interval"):
        port["fast_hello_interval_ms"] = int(value.removesuffix(" ms"))
    if value := fields.get("Port fast-hello operational state"):
        port["fast_hello_state"] = value
    return port


@register(OS.CISCO_IOSXE, "show udld")
class ShowUdldParser(BaseParser[ShowUdldResult, "ShowUdldResultWithNulls"]):
    """Parse each local port independently of its neighbors."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowUdldResult:
        """Read unindented port fields only."""
        ports: dict[str, UdldPort] = {}
        for block in re.split(r"(?m)^Interface +", output)[1:]:
            name, _, body = block.partition("\n")
            fields = dict(re.findall(r"(?m)^([A-Za-z][^:\n]+): *(.+?) *$", body))
            ports[canonical_interface_name(name.strip(), os=OS.CISCO_IOSXE)] = _port(
                fields
            )
        if not ports:
            msg = "Missing UDLD interfaces"
            raise ValueError(msg)
        return {"interfaces": ports}
