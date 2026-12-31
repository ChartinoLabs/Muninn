"""Parse 'show inventory' on Cisco AireOS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    cells,
    dotted,
    lines,
    match,
    present,
    put,
    settings,
    split_at,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_inventory import ShowInventoryResultWithNulls


SupplyId = Annotated[str, SchemaDoc("Power supply number.")]
ItemName = Annotated[str, SchemaDoc("Inventory item name.")]


class Item(TypedDict, total=False):
    """Description and hardware identifiers."""

    description: str
    pid: str
    vid: str
    serial_number: str


class ShowInventoryResult(TypedDict):
    """Inventory by item name and controller capacity."""

    burned_in_mac_address: NotRequired[str]
    maximum_number_of_aps_supported: NotRequired[int]
    power_supplies: NotRequired[dict[SupplyId, str]]
    inventory: dict[ItemName, Item]


def _controller(rows: list[str]) -> dict:
    fields = []
    supplies: dict[str, str] = {}
    for row in rows:
        label, value = dotted(row)
        if supply := re.fullmatch(r"Power Supply (\d+)", label):
            if present(value):
                put(supplies, supply[1], value, row)
        else:
            fields.append(row)
    result = settings(
        fields,
        {
            "Burned-in MAC Address": "burned_in_mac_address",
            "Maximum number of APs supported": ("maximum_number_of_aps_supported", int),
        },
    )
    if supplies:
        result["power_supplies"] = supplies
    return result


@register(OS.CISCO_AIREOS, "show inventory")
class ShowInventoryParser(
    BaseParser[ShowInventoryResult, "ShowInventoryResultWithNulls"]
):
    """Parse 'show inventory'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INVENTORY})

    @classmethod
    def parse(cls, output: str) -> ShowInventoryResult:
        """Read the chassis records and any reported power supplies."""
        preamble, rows = split_at(lines(output), "NAME:")
        result = _controller(preamble)
        items: dict[str, Item] = {}
        while rows:
            name = match(r'NAME:\s*"([^"]+)"\s*,\s*DESCR:\s*"([^"]*)"', rows.pop(0))
            if not rows:
                raise ValueError(f"Missing inventory identifiers: {name[0]}")
            ids = match(
                r"PID:\s*([^,]*?)\s*,\s*VID:\s*([^,]*?)\s*,\s*SN:\s*(\S*)", rows.pop(0)
            )
            item = cells(
                ids[0],
                ("description", "pid", "vid", "serial_number"),
                (name[2], *ids.groups()),
            )
            put(items, name[1], cast(Item, item), name[0])
        result["inventory"] = items
        return cast(ShowInventoryResult, result)
