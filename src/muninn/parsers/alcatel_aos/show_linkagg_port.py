"""Parse Alcatel-Lucent AOS 'show linkagg port' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.alcatel_aos._aos_fields import (
    cells,
    columns,
    insert,
    lines,
    port,
    reported,
    table,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.alcatel_aos.show_linkagg_port import (
        ShowLinkaggPortResultWithNulls,
    )


class Member(TypedDict, total=False):
    """Aggregation membership and link status."""

    aggregate: str
    snmp_id: str
    status: str
    agg: str
    oper: str
    link: str
    primary: bool


class ShowLinkaggPortResult(TypedDict):
    """Link aggregation members by port."""

    ports: dict[InterfaceName, Member]


_HEADING = "Slot/Port Aggregate SNMP Id Status Agg Oper Link Prim"
_FIELDS = ("aggregate", "snmp_id", "status", "agg", "oper", "link")


@register(OS.ALCATEL_AOS, "show linkagg port")
class ShowLinkaggPortParser(
    BaseParser[ShowLinkaggPortResult, "ShowLinkaggPortResultWithNulls"]
):
    """Parse 'show linkagg port'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LAG, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLinkaggPortResult:
        """Parse the output of 'show linkagg port'."""
        _, cuts, rows = table(
            lines(output, cls.command, aligned=True), _HEADING, "Chassis/" + _HEADING
        )
        result = ShowLinkaggPortResult(ports={})
        for row in rows:
            parts = columns(row, cuts)
            if len(parts) != 8:
                raise ValueError(f"Invalid aggregate member: {row}")
            name, *values, primary = parts
            member = cast(Member, cells(row, _FIELDS, values))
            if reported(primary):
                if primary.upper() not in ("YES", "NO"):
                    raise ValueError(f"Invalid primary state: {row}")
                member["primary"] = primary.upper() == "YES"
            insert(result["ports"], port(name, row), member, row)
        return result
