"""Parse HP ProCurve 'show port-security' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_procurve._procurve_fields import insert, lines, port, table
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_procurve.show_port_security import (
        ShowPortSecurityResultWithNulls,
    )


class PortSecurity(TypedDict):
    """Learning mode, action, and eavesdrop prevention."""

    learn_mode: str
    action: NotRequired[str]
    eavesdrop_prevention: NotRequired[str]


class ShowPortSecurityResult(TypedDict):
    """Port security settings by port."""

    interfaces: dict[InterfaceName, PortSecurity]


@register(OS.HP_PROCURVE, "show port-security")
class ShowPortSecurityParser(
    BaseParser[ShowPortSecurityResult, "ShowPortSecurityResultWithNulls"]
):
    """Parse 'show port-security'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPortSecurityResult:
        """Read the output of 'show port-security'."""
        rows = lines(output, cls.command, "Port Security")
        result = ShowPortSecurityResult(interfaces={})
        for row, cells in table(rows, "Port Learn Mode | Action Eavesdrop Prevention"):
            name, learn, action, prevention = cells
            if not populated(learn):
                raise ValueError(f"Missing security settings: {row}")
            entry = PortSecurity(learn_mode=learn)
            if populated(prevention):
                entry["eavesdrop_prevention"] = prevention
            if populated(action):
                entry["action"] = action
            insert(result["interfaces"], port(name, row), entry, row)
        return result
