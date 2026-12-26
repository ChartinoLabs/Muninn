"""Parse Junos show ospf database summary output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AreaId, InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._ospf import NUMBER, LsaType, insert, lines

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_ospf_database_summary import (
        ShowOspfDatabaseSummaryResultWithNulls,
    )


class ShowOspfDatabaseSummaryResult(TypedDict):
    """LSA counts by area or AS scope, and interface area assignments."""

    areas: dict[AreaId, dict[LsaType, int]]
    externals: NotRequired[dict[LsaType, int]]
    interfaces: NotRequired[dict[InterfaceName, str]]


@register(OS.JUNIPER_JUNOS, "show ospf database summary")
class ShowOspfDatabaseSummaryParser(
    BaseParser[ShowOspfDatabaseSummaryResult, "ShowOspfDatabaseSummaryResultWithNulls"]
):
    """Parse Junos OSPF database summary output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfDatabaseSummaryResult:
        """Distinguish area count headings from interface area assignments."""
        result = ShowOspfDatabaseSummaryResult(areas={})
        counts = None
        rows = lines(output)
        for line in rows:
            if match := re.fullmatch(r"Interface (\S+):", line):
                interface = canonical_interface_name(match[1], os=OS.JUNIPER_JUNOS)
                area = next(rows, "")
                if not (assignment := re.fullmatch(r"Area (\S+):", area)):
                    raise ValueError(f"Expected area after {line} {area}")
                insert(
                    result.setdefault("interfaces", {}), interface, assignment[1], line
                )
                counts = None
            elif match := re.fullmatch(r"Area (\S+):", line):
                counts = insert(result["areas"], match[1], {}, line)
            elif line == "Externals:":
                counts = result.setdefault("externals", {})
            elif counts is not None and (
                match := re.fullmatch(rf"({NUMBER})\s+(\S+) LSAs", line)
            ):
                if match[1].isdecimal():
                    insert(counts, match[2], int(match[1]), line)
            else:
                raise ValueError(f"Unexpected OSPF database summary row: {line}")
        if not any(result["areas"].values()):
            raise ValueError("No area LSA counts found")
        return result
