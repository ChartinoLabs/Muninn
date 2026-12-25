"""Parse IOS-XE show mpls mldp count."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._mpls import NUMBER, MplsLines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_mldp_count import ShowMplsMldpCountResultWithNulls


class Database(TypedDict, total=False):
    """Entry totals in the mLDP database."""

    mp2mp_entries: int
    p2mp_entries: int
    total_entries: int


class ShowMplsMldpCountResult(TypedDict, total=False):
    """Database, root, and neighbor totals."""

    database: Database
    roots: int
    neighbors: int


@register(OS.CISCO_IOSXE, "show mpls mldp count")
class ShowMplsMldpCountParser(
    BaseParser[ShowMplsMldpCountResult, "ShowMplsMldpCountResultWithNulls"]
):
    """Parse show mpls mldp count."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsMldpCountResult:
        """Read each counter under its mLDP heading."""
        lines = MplsLines(command_body(output, r"sh(?:ow)? mpls mldp count"))
        lines.take("MLDP Database Summary:")
        fields = Database()
        if (row := lines.accept(rf"Number of MP2MP Entries\s*:\s*{NUMBER}")) and row[1]:
            fields["mp2mp_entries"] = int(row[1])
        if (row := lines.accept(rf"Number of P2MP Entries\s*:\s*{NUMBER}")) and row[1]:
            fields["p2mp_entries"] = int(row[1])
        if (row := lines.accept(rf"Total Number of Entries\s*:\s*{NUMBER}")) and row[1]:
            fields["total_entries"] = int(row[1])
        result = ShowMplsMldpCountResult()
        if fields:
            result["database"] = fields
        if lines.accept("MLDP Root Count:"):
            row = lines.take(rf"Total Number of MLDP roots:\s*{NUMBER}")
            if row[1]:
                result["roots"] = int(row[1])
        if lines.accept("MLDP Neighbor Count:"):
            row = lines.take(rf"Total Number of MLDP neighbors:\s*{NUMBER}")
            if row[1]:
                result["neighbors"] = int(row[1])
        lines.finish()
        if not result:
            raise ValueError("No mLDP counts")
        return result
