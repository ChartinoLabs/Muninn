"""Parse 'interface ethernet poe print' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._print_rows import named_rows
from ._print_table import table_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.interface_ethernet_poe_print import (
        InterfaceEthernetPoePrintResultWithNulls,
    )


class PoePort(TypedDict):
    """Power output, priority, and power cycling settings."""

    poe_out: str
    poe_voltage: NotRequired[str]
    poe_priority: NotRequired[int]
    power_cycle_ping_enabled: bool
    power_cycle_interval: NotRequired[str]


class InterfaceEthernetPoePrintResult(TypedDict):
    """PoE settings by Ethernet port name."""

    interfaces: dict[InterfaceName, PoePort]


@register(OS.MIKROTIK_ROUTEROS, "interface ethernet poe print without-paging")
@register(OS.MIKROTIK_ROUTEROS, "interface ethernet poe print")
class InterfaceEthernetPoePrintParser(
    BaseParser[
        InterfaceEthernetPoePrintResult, "InterfaceEthernetPoePrintResultWithNulls"
    ]
):
    """Read PoE settings with or without the voltage column."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.POE}
    )

    @classmethod
    def parse(cls, output: str) -> InterfaceEthernetPoePrintResult:
        """Parse 'interface ethernet poe print' output."""
        cycle = "POE-PRIORITY POWER-CYCLE-PING-ENABLED POWER-CYCLE-INTERVAL"
        rows = table_rows(
            output, f"# NAME POE-OUT {cycle}", f"# NAME POE-OUT POE-VOLTAGE {cycle}"
        )
        return {"interfaces": named_rows(rows, PoePort, interfaces=True)}
