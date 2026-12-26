"""Parse IOS-XE ESS subscriber L4 redirect records."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines, is_placeholder
from muninn.parsers.iosxe._l2vpn import match_columns
from muninn.parsers.iosxe._security import IP_ADDRESS, NUMBER, PLACEHOLDER, Lines
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_ess_fp_active_l4r import (
        ShowPlatformSoftwareEssFpActiveL4rResultWithNulls,
    )


Segment = Annotated[str, SchemaDoc("Subscriber segment identifier.")]
Evsi = Annotated[str, SchemaDoc("EVSI within the subscriber segment.")]


class SubscriberRecord(TypedDict, total=False):
    """Subscriber L4redirect settings and forwarding state."""

    class_in: int
    class_out: int
    qfp_hdl: int
    aom_state: str
    srv_ip: str
    srv_port: int


class ShowPlatformSoftwareEssFpActiveL4rResult(TypedDict):
    """Subscriber L4redirect records by segment and EVSI."""

    total: NotRequired[int]
    segments: dict[Segment, dict[Evsi, SubscriberRecord]]


def _record(lines: Lines) -> tuple[str, str, SubscriberRecord]:
    row = match_columns(
        re.compile(rf"(0x[\da-fA-F]+)\s+{NUMBER}\s+{NUMBER}\s+(\d+)"),
        lines.rows.popleft(),
        [0, 41, 53, 65],
    )
    record: SubscriberRecord = {}
    if row[2]:
        record["class_in"] = int(row[2])
    if row[3]:
        record["class_out"] = int(row[3])
    if not lines.rows or lines.next_line.startswith("0x"):
        return row[1], row[4], record
    server = match_columns(
        re.compile(rf"({IP_ADDRESS}|{PLACEHOLDER})\s+{NUMBER}\s+{NUMBER}\s+(.+)"),
        lines.rows.popleft().ljust(41),
        [0, 41, 53, 65],
    )
    if not is_placeholder(server[1]):
        record["srv_ip"] = server[1]
    if server[2]:
        record["srv_port"] = int(server[2])
    if server[3]:
        record["qfp_hdl"] = int(server[3])
    if not is_placeholder(server[4]):
        record["aom_state"] = server[4]
    return row[1], row[4], record


@register(OS.CISCO_IOSXE, "show platform software ess fp active l4r")
class ShowPlatformSoftwareEssFpActiveL4rParser(
    BaseParser[
        ShowPlatformSoftwareEssFpActiveL4rResult,
        "ShowPlatformSoftwareEssFpActiveL4rResultWithNulls",
    ]
):
    """Parse ESS subscriber L4 redirect records on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareEssFpActiveL4rResult:
        """Read both lines of each subscriber record, including repeated segments."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        header = lines.expect(rf"Subscriber L4redirect records: Total\s*:\s*{NUMBER}")
        lines.expect(r"Segment\s+ClassIn\s+ClassOut\s+EVSI")
        lines.expect(r"SrvIP\s+SrvPort\s+QFP Hdl\s+AOM State")
        lines.expect(SEPARATOR_DASH)
        result = ShowPlatformSoftwareEssFpActiveL4rResult(segments={})
        if header[1]:
            result["total"] = int(header[1])
        while lines.rows:
            line = lines.next_line
            segment, evsi, record = _record(lines)
            add(result["segments"].setdefault(segment, {}), evsi, record, line)
        if not result["segments"] and result.get("total") != 0:
            raise ValueError("Missing subscriber records")
        return result
