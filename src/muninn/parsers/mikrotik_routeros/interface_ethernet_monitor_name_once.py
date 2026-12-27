"""Parse 'interface ethernet monitor name once' on MikroTik RouterOS."""

import re
from collections.abc import Iterable
from itertools import chain
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._print_rows import add, entry, identifier, interface_name, labeled_fields, lines

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.interface_ethernet_monitor_name_once import (
        InterfaceEthernetMonitorNameOnceResultWithNulls,
    )


Offset = Annotated[str, SchemaDoc("Hexadecimal EEPROM offset.")]


class Monitor(TypedDict):
    """Link state, capabilities, and SFP measurements with their printed units."""

    status: str
    auto_negotiation: NotRequired[str]
    rate: NotRequired[str]
    full_duplex: NotRequired[bool]
    tx_flow_control: NotRequired[bool]
    rx_flow_control: NotRequired[bool]
    supported: NotRequired[list[str]]
    advertising: NotRequired[list[str]]
    link_partner_advertising: NotRequired[list[str]]
    sfp_module_present: NotRequired[bool]
    sfp_rx_loss: NotRequired[bool]
    sfp_tx_fault: NotRequired[bool]
    sfp_type: NotRequired[str]
    sfp_connector_type: NotRequired[str]
    sfp_link_length_50um: NotRequired[str]
    sfp_link_length_62um: NotRequired[str]
    sfp_vendor_name: NotRequired[str]
    sfp_vendor_part_number: NotRequired[str]
    sfp_vendor_revision: NotRequired[str]
    sfp_vendor_serial: NotRequired[str]
    sfp_manufacturing_date: NotRequired[str]
    sfp_wavelength: NotRequired[str]
    sfp_temperature: NotRequired[str]
    sfp_supply_voltage: NotRequired[str]
    sfp_tx_bias_current: NotRequired[str]
    sfp_tx_power: NotRequired[str]
    sfp_rx_power: NotRequired[str]
    eeprom_checksum: NotRequired[str]
    eeprom: NotRequired[dict[Offset, str]]


class InterfaceEthernetMonitorNameOnceResult(TypedDict):
    """Ethernet monitor readings by interface name."""

    interfaces: dict[InterfaceName, Monitor]


_DUMP = re.compile(r"([\da-fA-F]{4}):\s+((?:[\da-fA-F]{2}\s+){16}.+)")


def _eeprom(rows: Iterable[str]) -> dict[str, str]:
    dump: dict[str, str] = {}
    for line in rows:
        match = _DUMP.fullmatch(line)
        if not match:
            raise ValueError(f"Invalid EEPROM data: {line}")
        add(dump, match[1], match[2], line)
    return dump


@register(
    OS.MIKROTIK_ROUTEROS,
    r'interface ethernet monitor (?P<name>"[^"|]+"|[^\s|"]+) once(?: without-paging)?',
    doc_template="interface ethernet monitor <name> once [without-paging]",
)
class InterfaceEthernetMonitorNameOnceParser(
    BaseParser[
        InterfaceEthernetMonitorNameOnceResult,
        "InterfaceEthernetMonitorNameOnceResultWithNulls",
    ]
):
    """Read a single Ethernet link and optional transceiver diagnostics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> InterfaceEthernetMonitorNameOnceResult:
        """Parse 'interface ethernet monitor name once' output."""
        rows = (line.strip() for line in lines(output))
        labels = {key.replace("_", "-") for key in Monitor.__annotations__}
        properties = []
        dump = None
        for line in rows:
            if line.startswith("eeprom:"):
                dump = _eeprom(chain([line.removeprefix("eeprom:").strip()], rows))
                break
            properties.append(line)
        fields = labeled_fields(properties, labels | {"name"})
        name = interface_name(identifier(fields, "name", output))
        monitor = entry(Monitor, fields, output)
        if dump:
            monitor["eeprom"] = dump
        return {"interfaces": {name: monitor}}
