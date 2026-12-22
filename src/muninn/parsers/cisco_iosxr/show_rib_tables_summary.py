"""Parse IOS-XR show rib tables summary."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rib_tables_summary import ResultWithNulls

Family = Annotated[str, SchemaDoc("Address family, either `IPv4` or `IPv6`.")]
TableType = Annotated[
    str, SchemaDoc("Subsequent address family, such as `unicast` or `multicast`.")
]


class Counts(TypedDict, total=False):
    """Cumulative SAFI counts."""

    tables: int
    prefixes: int


class Result(TypedDict):
    """Counts by AFI and SAFI."""

    address_families: dict[Family, dict[TableType, Counts]]


@register(OS.CISCO_IOSXR, "show rib tables summary")
class ShowRibTablesSummaryParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rib tables summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        families: dict[str, dict[str, Counts]] = {}
        current = None
        for line in map(str.strip, output.splitlines()):
            if m := re.fullmatch(
                (
                    r"Summary of number of tables and cumulative prefix counts in "
                    r"(\S+) RIB:"
                ),
                line,
            ):
                current = families.setdefault(m[1], {})
            elif current is not None and (
                m := re.fullmatch(
                    r"(?:Total number|Number) of (\S+) (tables|prefixes):\s*(\S+)", line
                )
            ):
                counts = current.setdefault(m[1], {})
                if m[2] == "tables":
                    counts["tables"] = int(m[3])
                else:
                    counts["prefixes"] = int(m[3])
        if not families or not all(families.values()):
            raise ValueError("Missing RIB counts")
        return {"address_families": families}
