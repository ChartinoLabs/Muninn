"""Parse Aruba AOS-CX 'show system inventory' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.aruba_aoscx._aoscx_fields import (
    cells,
    columns,
    insert,
    interface,
    lines,
    table,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_aoscx.show_system_inventory import (
        ShowSystemInventoryResultWithNulls,
    )


ComponentType = Annotated[str, SchemaDoc("Inventory component type.")]
Location = Annotated[str, SchemaDoc("Location of the installed component.")]


class Component(TypedDict, total=False):
    """Identification details of an installed component."""

    product_number: str
    description: str
    serial_number: str
    hardware_version: str


class ShowSystemInventoryResult(TypedDict):
    """System inventory by component type and location."""

    inventory: dict[ComponentType, dict[Location, Component]]


_HEADER = "Type Location Product Description Serial Hardware"


@register(OS.ARUBA_AOSCX, "show system inventory")
class ShowSystemInventoryParser(
    BaseParser[ShowSystemInventoryResult, "ShowSystemInventoryResultWithNulls"]
):
    """Parse 'show system inventory'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSystemInventoryResult:
        """Identify components by type and installation location."""
        rows = lines(output, cls.command)
        if " ".join(rows[0].split()) != _HEADER:
            raise ValueError(f"Expected inventory labels: {rows[0]}")
        result = ShowSystemInventoryResult(inventory={})
        for row in table(rows[1:], "Number Number Version"):
            kind, location, *values = columns(row, rows[0])
            if not populated(kind) or len(location.split()) != 1 or not any(values):
                raise ValueError(f"Invalid inventory row: {row}")
            if kind == "Transceiver":
                location = interface(location)
            keys = (
                "product_number",
                "description",
                "serial_number",
                "hardware_version",
            )
            entry = cast(Component, cells(row, keys, values))
            insert(result["inventory"].setdefault(kind, {}), location, entry, row)
        return result
