"""Parse IOS-XE 'show vlan virtual-port' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._columns import NUMBER
from ._security import Lines
from ._timing import add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vlan_virtual_port import (
        ShowVlanVirtualPortResultWithNulls,
    )


SlotNumber = Annotated[str, SchemaDoc("Chassis slot number.")]


class ShowVlanVirtualPortResult(TypedDict):
    """Virtual port totals for the chassis and each reported slot."""

    slots: NotRequired[dict[SlotNumber, int]]
    total_chassis_virtual_ports: NotRequired[int]


@register(OS.CISCO_IOSXE, "show vlan virtual-port")
class ShowVlanVirtualPortParser(
    BaseParser[ShowVlanVirtualPortResult, "ShowVlanVirtualPortResultWithNulls"]
):
    """Parse show vlan virtual-port."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VLAN, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlanVirtualPortResult:
        """Read the CLI output."""
        rows = Lines(output, cls.command)
        slots: dict[str, int] = {}
        while slot := rows.take(r"Slot (\d+)"):
            rows.expect(SEPARATOR_DASH)
            count = rows.expect(rf"Total slot virtual ports ({NUMBER})")
            if count[1].isdecimal():
                add(slots, slot[1], int(count[1]), slot[0])
        total = rows.take(rf"Total chassis virtual ports ({NUMBER})")
        rows.finish()
        result = ShowVlanVirtualPortResult()
        if total and total[1].isdecimal():
            result["total_chassis_virtual_ports"] = int(total[1])
        if slots:
            result["slots"] = slots
        if not result:
            raise ValueError("Missing virtual port counts")
        return result
