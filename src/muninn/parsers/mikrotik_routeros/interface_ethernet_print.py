"""Parse 'interface ethernet print' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._print_rows import named_rows
from ._print_table import table_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.interface_ethernet_print import (
        InterfaceEthernetPrintResultWithNulls,
    )


class EthernetPort(TypedDict):
    """Settings printed for an Ethernet port."""

    flags: NotRequired[list[str]]
    mtu: NotRequired[int | str]
    mac_address: str
    arp: str
    switch: NotRequired[str]


class InterfaceEthernetPrintResult(TypedDict):
    """Ethernet ports by name."""

    interfaces: dict[InterfaceName, EthernetPort]


@register(OS.MIKROTIK_ROUTEROS, "interface ethernet print without-paging")
@register(OS.MIKROTIK_ROUTEROS, "interface ethernet print")
class InterfaceEthernetPrintParser(
    BaseParser[InterfaceEthernetPrintResult, "InterfaceEthernetPrintResultWithNulls"]
):
    """Read Ethernet port settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> InterfaceEthernetPrintResult:
        """Parse 'interface ethernet print' output."""
        rows = table_rows(output, "# NAME MTU MAC-ADDRESS ARP SWITCH")
        return {"interfaces": named_rows(rows, EthernetPort, interfaces=True)}
