"""Parse 'interface bridge host print terse' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.patterns import MAC_ADDRESS_COLON_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VlanId
from muninn.tags import ParserTag

from ._print_rows import add, entry, identifier, interface_name, print_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.interface_bridge_host_print_terse import (
        InterfaceBridgeHostPrintTerseResultWithNulls,
    )


MacAddress = Annotated[str, SchemaDoc("Host MAC address.")]


class BridgeHost(TypedDict):
    """Host flags and interface associations."""

    flags: NotRequired[list[str]]
    comment: NotRequired[str]
    interface: str
    on_interface: NotRequired[str]


class Bridge(TypedDict):
    """MAC tables for a bridge and any printed VLANs."""

    hosts: NotRequired[dict[MacAddress, BridgeHost]]
    vlans: NotRequired[dict[VlanId, dict[MacAddress, BridgeHost]]]


class InterfaceBridgeHostPrintTerseResult(TypedDict):
    """Host tables by bridge interface name."""

    bridges: dict[InterfaceName, Bridge]


@register(OS.MIKROTIK_ROUTEROS, "interface bridge host print terse without-paging")
@register(OS.MIKROTIK_ROUTEROS, "interface bridge host print terse")
class InterfaceBridgeHostPrintTerseParser(
    BaseParser[
        InterfaceBridgeHostPrintTerseResult,
        "InterfaceBridgeHostPrintTerseResultWithNulls",
    ]
):
    """Read bridge forwarding entries by MAC address."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> InterfaceBridgeHostPrintTerseResult:
        """Parse 'interface bridge host print terse' output."""
        bridges: dict[str, Bridge] = {}
        for line, fields in print_rows(output):
            name = interface_name(identifier(fields, "bridge", line))
            mac = identifier(fields, "mac-address", line)
            if not MAC_ADDRESS_COLON_RE.fullmatch(mac):
                raise ValueError(f"Invalid host MAC address: {line}")
            bridge = bridges.setdefault(name, {})
            vid = fields.pop("vid", None)
            if populated(vid):
                hosts = bridge.setdefault("vlans", {}).setdefault(vid, {})
            else:
                hosts = bridge.setdefault("hosts", {})
            add(hosts, mac, entry(BridgeHost, fields, line), line)
        if not bridges:
            raise ValueError("No bridge hosts found")
        return {"bridges": bridges}
