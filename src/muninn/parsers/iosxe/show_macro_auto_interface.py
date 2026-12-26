"""Parse IOS-XE show macro auto interface output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_macro_auto_interface import (
        ShowMacroAutoInterfaceResultWithNulls,
    )


class SmartPort(TypedDict):
    """Per-interface Auto Smart Port settings and macro description."""

    auto_smart_port: NotRequired[bool | str]
    fallback: NotRequired[str]
    macro_description: NotRequired[str]


class ShowMacroAutoInterfaceResult(TypedDict):
    """Global Auto Smart Port status and interface settings."""

    auto_smart_ports: NotRequired[str]
    fallback_protocol: NotRequired[str]
    fallback_status: NotRequired[str]
    interfaces: dict[InterfaceName, SmartPort]


def _port(row: re.Match[str]) -> SmartPort:
    # Long interfaces push all three columns to the right together.
    # Fallback and Macro start 18 and 30 spaces after the state starts.
    first = max(14, len(row[1]) + 6)
    cells = iter(re.finditer(CELL, row[0]))
    next(cells)  # Interface
    cell = next(cells)
    port = SmartPort()
    if cell.start() < first + 12:
        first = cell.start()
        if has_value(state := cell[0]):
            port["auto_smart_port"] = {"TRUE": True, "FALSE": False}.get(state, state)
        cell = next(cells, None)
    if cell and cell.start() < first + 25:
        if has_value(cell[0]):
            port["fallback"] = cell[0]
        cell = next(cells, None)
    if cell and has_value(description := row[0][cell.start() :]):
        port["macro_description"] = description
    return port


@register(OS.CISCO_IOSXE, "show macro auto interface")
@register(
    OS.CISCO_IOSXE,
    rf"show macro auto interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show macro auto interface <interface>",
)
class ShowMacroAutoInterfaceParser(
    BaseParser[ShowMacroAutoInterfaceResult, "ShowMacroAutoInterfaceResultWithNulls"]
):
    """Parse show macro auto interface on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacroAutoInterfaceResult:
        """Read the CLI output."""
        lines = Lines(output, r"show macro auto interface(?: .+)?")
        lines.expect("Global Auto Smart Port Status")
        result = ShowMacroAutoInterfaceResult(interfaces={})
        if status := lines.value("Auto Smart Ports (.+)"):
            result["auto_smart_ports"] = status
        if fallback := lines.take(rf"Fallback\s*:\s*({CELL})\s+(.+)"):
            if has_value(fallback[1]):
                result["fallback_protocol"] = fallback[1]
            if has_value(fallback[2]):
                result["fallback_status"] = fallback[2]
        lines.expect(r"Interface\s+Auto Smart Port\s+Fallback\s+Macro Description\(s\)")
        lines.expect("-+")
        while row := lines.client(rf"({INTERFACE_NAME})\s+(?!{INTERFACE_NAME}\b)\S.*"):
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            add(result["interfaces"], name, _port(row), row[0])
        lines.finish()
        if not result["interfaces"]:
            raise ValueError("Missing Auto Smart Port interfaces")
        return result
