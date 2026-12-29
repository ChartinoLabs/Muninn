"""Parse Fortinet FortiOS 'execute date' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.fortinet_fortios._fortios_fields import lines, match_row
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.execute_date import ExecuteDateResultWithNulls


class ExecuteDateResult(TypedDict):
    """FortiOS calendar date."""

    current_date: str


@register(OS.FORTINET_FORTIOS, "execute date")
class ExecuteDateParser(BaseParser[ExecuteDateResult, "ExecuteDateResultWithNulls"]):
    """Parse 'execute date'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ExecuteDateResult:
        """Read the current date."""
        row = "\n".join(lines(output))
        return {
            "current_date": match_row(r"current date is:\s*(\d{4}-\d\d-\d\d)", row)[1]
        }
