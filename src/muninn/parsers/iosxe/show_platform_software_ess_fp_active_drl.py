"""Parse IOS-XE ESS subscriber policing records."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines, is_placeholder, number_fields
from muninn.parsers.iosxe._l2vpn import match_columns
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_ess_fp_active_drl import (
        ShowPlatformSoftwareEssFpActiveDrlResultWithNulls,
    )


Segment = Annotated[str, SchemaDoc("Subscriber segment identifier.")]
Evsi = Annotated[str, SchemaDoc("EVSI within the subscriber segment.")]


class SubscriberRecord(TypedDict, total=False):
    """Subscriber Policing settings and forwarding state."""

    class_in: int
    class_out: int
    qfp_hdl: int
    aom_state: str
    in_rate: int
    in_bc: int
    in_be: int
    out_rate: int
    out_bc: int
    out_be: int


class ShowPlatformSoftwareEssFpActiveDrlResult(TypedDict):
    """Subscriber Policing records by segment and EVSI."""

    total: NotRequired[int]
    segments: dict[Segment, dict[Evsi, SubscriberRecord]]


def _record(lines: Lines) -> tuple[str, str, SubscriberRecord]:
    row = match_columns(
        re.compile(rf"(0x[\da-fA-F]+)\s+{NUMBER}\s+{NUMBER}\s+(\d+)\s+{NUMBER}\s+(.+)"),
        lines.rows.popleft(),
        [0, 20, 32, 44, 56, 68],
    )
    record: SubscriberRecord = {}
    if row[2]:
        record["class_in"] = int(row[2])
    if row[3]:
        record["class_out"] = int(row[3])
    if row[5]:
        record["qfp_hdl"] = int(row[5])
    if not is_placeholder(row[6]):
        record["aom_state"] = row[6]
    if not lines.rows or lines.next_line.startswith("0x"):
        return row[1], row[4], record
    rates = match_columns(
        re.compile(r"\s+".join([NUMBER] * 6)),
        lines.rows.popleft().ljust(20),
        [0, 20, 32, 44, 56, 68],
    )
    record.update(
        cast(
            SubscriberRecord,
            number_fields(
                rates, "in_rate", "in_bc", "in_be", "out_rate", "out_bc", "out_be"
            ),
        )
    )
    return row[1], row[4], record


@register(OS.CISCO_IOSXE, "show platform software ess fp active drl")
class ShowPlatformSoftwareEssFpActiveDrlParser(
    BaseParser[
        ShowPlatformSoftwareEssFpActiveDrlResult,
        "ShowPlatformSoftwareEssFpActiveDrlResultWithNulls",
    ]
):
    """Parse ESS subscriber policing records on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareEssFpActiveDrlResult:
        """Read both lines of each subscriber record, including repeated segments."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        header = lines.expect(rf"Subscriber Policing records: Total\s*:\s*{NUMBER}")
        lines.expect(r"Segment\s+ClassIn\s+ClassOut\s+EVSI\s+QFP Hdl\s+AOM State")
        lines.expect(r"InRate\s+InBc\s+InBe\s+OutRate\s+OutBc\s+OutBe")
        lines.expect(SEPARATOR_DASH)
        result = ShowPlatformSoftwareEssFpActiveDrlResult(segments={})
        if header[1]:
            result["total"] = int(header[1])
        while lines.rows:
            line = lines.next_line
            segment, evsi, record = _record(lines)
            add(result["segments"].setdefault(segment, {}), evsi, record, line)
        if not result["segments"] and result.get("total") != 0:
            raise ValueError("Missing subscriber records")
        return result
