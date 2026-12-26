"""Parse show alignment on IOS and IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, number_fields
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_alignment import ShowAlignmentResultWithNulls

Address = Annotated[str, SchemaDoc("Memory address in hexadecimal.")]


class Access(TypedDict):
    """Memory access and traceback addresses."""

    count: NotRequired[int]
    access: NotRequired[str]
    type: NotRequired[str]
    traceback: list[str]


class ShowAlignmentResult(TypedDict):
    """Software details and recorded memory accesses."""

    software: str
    version: str
    release: str
    compiled: str
    compiled_by: str
    total_corrections: NotRequired[int]
    recorded_corrections: NotRequired[int]
    reads: NotRequired[int]
    writes: NotRequired[int]
    corrections: dict[Address, Access]
    total_spurious_accesses: NotRequired[int]
    recorded_spurious_accesses: NotRequired[int]
    spurious_accesses: dict[Address, Access]


def _accesses(lines: Lines, *, corrections: bool) -> dict[str, Access]:
    columns = r"(\S+)\s+(\S+)\s+" if corrections else ""
    trace = r"0x[\da-fA-F]+(?:\s+0x[\da-fA-F]+)*"
    entries: dict[str, Access] = {}
    while row := lines.take(rf"([\da-fA-F]+)\s+{NUMBER}\s+{columns}({trace})"):
        entry = Access(traceback=row.groups()[-1].split())
        if row[2]:
            entry["count"] = int(row[2])
        if corrections:
            entry["access"] = row[3]
            entry["type"] = row[4]
        while more := lines.take(trace):
            entry["traceback"].extend(more[0].split())
        add(entries, row[1], entry, row[0])
    return entries


@register(OS.CISCO_IOS, "show alignment")
@register(OS.CISCO_IOSXE, "show alignment")
class ShowAlignmentParser(
    BaseParser[ShowAlignmentResult, "ShowAlignmentResultWithNulls"]
):
    """Parse show alignment on IOS and IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowAlignmentResult:
        """Read alignment corrections and spurious accesses independently."""
        lines = Lines(output, cls.command)
        lines.expect("Alignment data for:")
        software = lines.expect(r"(.+), Version (\S+), (.+)")
        release = software[3]
        if continuation := lines.take(r"(?!Compiled ).+ SOFTWARE"):
            release += continuation[0]
        compiled = lines.expect(r"Compiled (.+) by (.+)")
        result = ShowAlignmentResult(
            software=software[1],
            version=software[2],
            release=release,
            compiled=compiled[1],
            compiled_by=compiled[2],
            corrections={},
            spurious_accesses={},
        )
        if not lines.take(r"No alignment data has been recorded\."):
            totals = lines.expect(
                rf"Total Corrections {NUMBER}, Recorded {NUMBER}"
                rf", Reads {NUMBER}, Writes {NUMBER}"
            )
            cast(dict, result).update(
                number_fields(
                    totals,
                    "total_corrections",
                    "recorded_corrections",
                    "reads",
                    "writes",
                )
            )
            lines.expect(r"Initial\s+Initial")
            lines.expect(r"Address\s+Count\s+Access\s+Type\s+Traceback")
            result["corrections"] = _accesses(lines, corrections=True)
        if not lines.take(r"No spurious memory references have been recorded\.?"):
            totals = lines.expect(
                rf"Total Spurious Accesses {NUMBER}, Recorded {NUMBER}"
            )
            cast(dict, result).update(
                number_fields(
                    totals, "total_spurious_accesses", "recorded_spurious_accesses"
                )
            )
            lines.expect(r"Address\s+Count\s+Traceback")
            result["spurious_accesses"] = _accesses(lines, corrections=False)
        lines.finish()
        return result
