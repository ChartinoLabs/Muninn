"""Parse IOS-XE show logging count."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_SPACE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._routing import add
from ._security import NUMBER, Lines, has_value, report_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_logging_count import ShowLoggingCountResultWithNulls

FacilityName = Annotated[str, SchemaDoc("Logging facility.")]
MessageName = Annotated[str, SchemaDoc("Message name within a logging facility.")]


class Message(TypedDict, total=False):
    """Occurrence count, severity, and last timestamp."""

    severity: int
    occurrences: int
    last_time: str


class Facility(TypedDict):
    """Messages and printed facility total."""

    messages: dict[MessageName, Message]
    total: NotRequired[int]


class ShowLoggingCountResult(TypedDict):
    """Logging counters grouped by facility."""

    facilities: dict[FacilityName, Facility]


_HEADER = r"Facility\s+Message Name\s+Sev\s+Occur\s+Last Time"
_ROW = rf"(\S+)\s+(\S+)\s+{NUMBER}\s+{NUMBER}(?:\s+(.+))?"


def _message_row(lines: Lines, header: str) -> re.Match[str] | None:
    text = lines.next_line
    message, severity, occur = (header.index(k) for k in ("Message", "Sev", "Occur"))
    end = occur + len("Occur")
    if text[severity:occur].strip() and text[occur:end].strip():
        if row := lines.take(_ROW):
            return row
    if (
        len(lines.rows) > 1
        and re.fullmatch(r"\S+\s+\S+", text)
        and lines.rows[1].startswith(" " * severity)
    ):
        # Only join a continuation made up of the remaining columns.
        if row := re.fullmatch(_ROW, text + " " + lines.rows[1].strip()):
            lines.rows.popleft()
            lines.rows.popleft()
            return row
    if len(text) > severity:
        # The numbers are right aligned. Last Time follows the count immediately.
        facility = text[:message].strip()
        name = text[message:severity].strip()
        sev = text[severity:occur].strip()
        count = text[occur:end].strip()
        last = text[end:].strip()
        if len(sev) == 3 and sev[-1].isdigit() and not text[severity - 1].isspace():
            name += sev[:-1]
            sev = sev[-1]
        aligned = f"{facility} {name} {sev or '-'} {count or '-'} {last}".rstrip()
        if row := re.fullmatch(_ROW, aligned):
            lines.rows.popleft()
            return row
    return lines.take(_ROW)


def _facility(lines: Lines, header: str) -> tuple[str, Facility]:
    messages: dict[str, Message] = {}
    name = ""
    while row := _message_row(lines, header):
        if not name:
            name = row[1]
        if row[1] != name:
            raise ValueError(f"Unexpected logging facility: {row[0]}")
        message: Message = {}
        if row[3]:
            message["severity"] = int(row[3])
        if row[4]:
            message["occurrences"] = int(row[4])
        if has_value(row[5]):
            message["last_time"] = row[5]
        add(messages, row[2], message, row[0])
    if not messages:
        raise ValueError(f"Expected logging count: {lines.next_line}")
    lines.expect(SEPARATOR_DASH_SPACE)
    total = lines.expect(rf"(\S+) TOTAL\s+{NUMBER}")
    if total[1] != name:
        raise ValueError(f"Mismatched facility total: {total[0]}")
    result: Facility = {"messages": messages}
    if total[2]:
        result["total"] = int(total[2])
    return name, result


@register(OS.CISCO_IOSXE, "show logging count")
class ShowLoggingCountParser(
    BaseParser[ShowLoggingCountResult, "ShowLoggingCountResultWithNulls"]
):
    """Parse facility message counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LOGGING})

    @classmethod
    def parse(cls, output: str) -> ShowLoggingCountResult:
        """Keep the printed last time, including its clock marker."""
        lines = Lines.from_rows(
            [line.rstrip() for line in report_rows(output, cls.command)]
        )
        header = lines.expect(_HEADER)[0]
        lines.expect("=+")
        facilities: dict[str, Facility] = {}
        while lines.rows:
            first = lines.next_line
            name, group = _facility(lines, header)
            add(facilities, name, group, first)
        if not facilities:
            raise ValueError("Missing logging counts")
        return {"facilities": facilities}
