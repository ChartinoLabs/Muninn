"""Parse IOS-XE show hw-module slot port-group mode output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._switching import reported
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_hw_module_slot_port_group_mode import (
        ShowHwModuleSlotPortGroupModeResultWithNulls,
    )

Slot = Annotated[str, SchemaDoc("Slot number.")]
PortGroup = Annotated[str, SchemaDoc("Port group number.")]


class Port(TypedDict):
    """Operating mode of a member port."""

    mode: NotRequired[str]


class ShowHwModuleSlotPortGroupModeResult(TypedDict):
    """Port modes by slot, group, and interface."""

    slots: dict[Slot, dict[PortGroup, dict[InterfaceName, Port]]]


_ROW = re.compile(rf"(?:(\d+)\s+(\d+)\s+)?({INTERFACE_NAME})(?:\s+(.+))?")


@register(
    OS.CISCO_IOSXE,
    r"show hw-module slot (?P<slot>\d+) port-group mode",
    doc_template="show hw-module slot <slot> port-group mode",
)
class ShowHwModuleSlotPortGroupModeParser(
    BaseParser[
        ShowHwModuleSlotPortGroupModeResult,
        "ShowHwModuleSlotPortGroupModeResultWithNulls",
    ]
):
    """Parse show hw-module slot port-group mode on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowHwModuleSlotPortGroupModeResult:
        """Carry the slot and group over to continuation rows."""
        slots: dict[str, dict[str, dict[str, Port]]] = {}
        ports = None
        lines = Lines("\n".join(cli_lines(output)))
        lines.take("-+")
        lines.expect(r"Slot\s+Port-group\s+Ports\s+Mode")
        lines.take("-+")
        while lines.rows:
            match = lines.expect(_ROW.pattern)
            if match[1]:
                ports = slots.setdefault(match[1], {}).setdefault(match[2], {})
            if ports is None:
                raise ValueError(f"Missing port group: {match[0]}")
            name = canonical_interface_name(match[3], os=OS.CISCO_IOSXE)
            entry = Port()
            mode = match[4]
            if (
                not mode
                and len(match[3]) >= 20
                and lines.rows
                and not _ROW.fullmatch(lines.next_line)
            ):
                mode = lines.expect(r"\S+")[0]
            if mode and reported(mode):
                entry["mode"] = mode
            add(ports, name, entry, match[0])
        if not slots:
            raise ValueError("No port groups found")
        return {"slots": slots}
