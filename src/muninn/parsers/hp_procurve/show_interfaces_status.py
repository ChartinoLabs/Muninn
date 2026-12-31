"""Parse HP ProCurve 'show interfaces status' output."""

from typing import TYPE_CHECKING, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_procurve._procurve_fields import (
    insert,
    lines,
    port,
    table,
    trunk,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_procurve.show_interfaces_status import (
        ShowInterfacesStatusResultWithNulls,
    )


class PortStatus(TypedDict, total=False):
    """Status and VLAN columns, including truncated port names."""

    name: str
    trunk: str
    status: Required[str]
    config_mode: str
    speed: str
    type: str
    tagged: int | str
    untagged: int | str


class ShowInterfacesStatusResult(TypedDict):
    """Status by printed port identifier."""

    interfaces: dict[InterfaceName, PortStatus]


_HEADER = "Port Name Status Config-mode Speed Type Tagged Untagged"
_FIELDS = ("name", "status", "config_mode", "speed", "type", "tagged", "untagged")


@register(OS.HP_PROCURVE, "show interfaces status")
class ShowInterfacesStatusParser(
    BaseParser[ShowInterfacesStatusResult, "ShowInterfacesStatusResultWithNulls"]
):
    """Parse 'show interfaces status'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesStatusResult:
        """Read the output of 'show interfaces status'."""
        result = ShowInterfacesStatusResult(interfaces={})
        for row, cells in table(lines(output, cls.command), _HEADER):
            name = port(cells[0], row)
            values = {
                key: int(text)
                if key in ("tagged", "untagged") and text.isdecimal()
                else text
                for key, text in zip(_FIELDS, cells[1:], strict=True)
                if populated(text)
            }
            if "status" not in values:
                raise ValueError(f"Missing status: {row}")
            if group := trunk(name):
                values["trunk"] = group
            insert(result["interfaces"], name, cast(PortStatus, values), row)
        return result
