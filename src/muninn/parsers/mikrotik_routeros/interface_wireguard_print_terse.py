"""Parse 'interface wireguard print terse' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._print_rows import named_rows, print_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.interface_wireguard_print_terse import (
        InterfaceWireguardPrintTerseResultWithNulls,
    )


class WireguardInterface(TypedDict):
    """Listening port, MTU, and reported keys."""

    flags: NotRequired[list[str]]
    mtu: NotRequired[int]
    listen_port: NotRequired[int]
    private_key: NotRequired[str]
    public_key: str


class InterfaceWireguardPrintTerseResult(TypedDict):
    """WireGuard settings by interface name."""

    interfaces: dict[InterfaceName, WireguardInterface]


@register(OS.MIKROTIK_ROUTEROS, "interface wireguard print terse without-paging")
@register(OS.MIKROTIK_ROUTEROS, "interface wireguard print terse")
class InterfaceWireguardPrintTerseParser(
    BaseParser[
        InterfaceWireguardPrintTerseResult,
        "InterfaceWireguardPrintTerseResultWithNulls",
    ]
):
    """Read WireGuard interfaces."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> InterfaceWireguardPrintTerseResult:
        """Parse 'interface wireguard print terse' output."""
        return {
            "interfaces": named_rows(
                print_rows(output), WireguardInterface, interfaces=True
            )
        }
