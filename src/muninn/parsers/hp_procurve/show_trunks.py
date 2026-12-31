"""Parse HP ProCurve 'show trunks' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_procurve._procurve_fields import (
    fields,
    insert,
    lines,
    port,
    table,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_procurve.show_trunks import ShowTrunksResultWithNulls


class TrunkPort(TypedDict):
    """Port details and trunk membership."""

    name: NotRequired[str]
    type: NotRequired[str]
    group: str
    group_type: NotRequired[str]


class ShowTrunksResult(TypedDict):
    """Load balancing and trunk member ports."""

    load_balancing_method: NotRequired[str]
    interfaces: dict[InterfaceName, TrunkPort]


@register(OS.HP_PROCURVE, "show trunks")
class ShowTrunksParser(BaseParser[ShowTrunksResult, "ShowTrunksResultWithNulls"]):
    """Parse 'show trunks'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LAG, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowTrunksResult:
        """Read the output of 'show trunks'."""
        rows = lines(output, cls.command)
        result = ShowTrunksResult(interfaces={})
        if rows[0].strip().startswith("Load Balancing Method"):
            cast(dict, result).update(
                fields(
                    [rows.pop(0)], {"Load Balancing Method": "load_balancing_method"}
                )
            )
        for row, cells in table(rows, "Port | Name Type | Group Type"):
            local, name, kind, group, group_type = cells
            entry = TrunkPort(group=port(group, row))
            if populated(name):
                entry["name"] = name
            if populated(kind):
                entry["type"] = kind
            if populated(group_type):
                entry["group_type"] = group_type
            insert(result["interfaces"], port(local, row), entry, row)
        return result
