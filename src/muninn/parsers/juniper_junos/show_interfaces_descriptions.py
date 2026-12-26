"""Parse Junos 'show interfaces descriptions' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._interface_tables import (
    InterfaceStatus,
    insert,
    interface_name,
    status,
    status_columns,
    table_rows,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_interfaces_descriptions import (
        ShowInterfacesDescriptionsResultWithNulls,
    )


class InterfaceDescription(InterfaceStatus):
    """Description and status of a physical or logical interface."""

    description: NotRequired[str]


class ShowInterfacesDescriptionsResult(TypedDict):
    """Interface descriptions keyed by name."""

    interfaces: dict[InterfaceName, InterfaceDescription]


@register(OS.JUNIPER_JUNOS, "show interfaces descriptions")
class ShowInterfacesDescriptionsParser(
    BaseParser[
        ShowInterfacesDescriptionsResult, "ShowInterfacesDescriptionsResultWithNulls"
    ]
):
    """Read show interfaces descriptions on Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesDescriptionsResult:
        """Preserve all text after the two state columns."""
        heading, rows = table_rows(
            output,
            cls.command,
            "Interface Admin Link Description",
        )
        interfaces: dict[str, InterfaceDescription] = {}
        for line in rows:
            parts = status_columns(line.strip(), heading.strip())
            entry = InterfaceDescription(**status(parts[1], parts[2]))
            if len(parts) == 4 and populated(parts[3]):
                entry["description"] = parts[3]
            insert(interfaces, interface_name(parts[0]), entry, line)
        return {"interfaces": interfaces}
