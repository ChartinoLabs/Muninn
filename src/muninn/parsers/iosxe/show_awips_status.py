"""Parse IOS-XE 'show awips status' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CELL, add, counter_value, is_placeholder, sparse_row
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_awips_status import AwipsResultWithNulls

RadioMac = Annotated[str, SchemaDoc("AP radio MAC address.")]


class RadioStatus(TypedDict, total=False):
    """AWIPS status and alarm count for one radio."""

    awips_status: str
    forensic_capture_status: str
    alarm_message_count: int


class AwipsResult(TypedDict):
    """AWIPS status by radio MAC address."""

    radios: dict[RadioMac, RadioStatus]


@register(
    OS.CISCO_IOSXE,
    rf"show awips status (?P<mac>{MAC_ADDRESS})",
    doc_template="show awips status <mac>",
)
class ShowAwipsStatusParser(BaseParser[AwipsResult, "AwipsResultWithNulls"]):
    """Parse AWIPS radio status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.WIRELESS, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> AwipsResult:
        """Read each radio row under the status heading."""
        lines = Lines(output, rf"show awips status {MAC_ADDRESS}")
        header = lines.expect(
            r"AP Radio MAC\s+(AWIPS Status)\s+(Forensic Capture Status)"
            r"\s+(Alarm Message Count)"
        )
        lines.expect("-+")
        gaps = tuple(header.start(i) - 1 for i in (1, 2, 3))
        radios: dict[str, RadioStatus] = {}
        while lines.rows:
            lines.rows[0] = sparse_row(lines.next_line, gaps)
            row = lines.expect(rf"({MAC_ADDRESS})\s+({CELL})\s+({CELL})\s+({CELL})")
            entry: RadioStatus = {}
            if not is_placeholder(row[2]):
                entry["awips_status"] = row[2]
            if not is_placeholder(row[3]):
                entry["forensic_capture_status"] = row[3]
            if (count := counter_value(row[4], row[0])) is not None:
                entry["alarm_message_count"] = count
            add(radios, row[1], entry, row[0])
        if not radios:
            raise ValueError("Missing AWIPS radio rows")
        return {"radios": radios}
