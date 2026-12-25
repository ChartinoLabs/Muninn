"""Parse IOS-XE show ip mrm status."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._multicast import CELL, counter, table_rows
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, SourceAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_mrm_status import ShowIpMrmStatusResultWithNulls

Timestamp = Annotated[str, SchemaDoc("Report month, day, and time.")]
Manager = Annotated[str, SchemaDoc("MRM manager address.")]
Receiver = Annotated[str, SchemaDoc("Test receiver address.")]


class Report(TypedDict, total=False):
    """Packet loss or duplication and extended highest sequence received."""

    packet_loss_dup: int
    packet_loss_dup_percent: int
    ehsr: int


Reports = dict[Manager, dict[SourceAddress, dict[Receiver, Report]]]


class ShowIpMrmStatusResult(TypedDict):
    """Cached reports by timestamp, manager, test sender, and receiver."""

    reports: dict[Timestamp, Reports]


_TIMESTAMP = r"[A-Za-z]+\s+\d+\s+\d+:\d+:\d+"
_ROW = re.compile(
    rf"({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+"
    rf"({CELL})\s+\(({CELL})%\)(?:\s+({CELL}))?"
)


def _report(line: str, reports: Reports) -> None:
    match = _ROW.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid MRM report: {line}")
    manager, sender, receiver, loss, percent, ehsr = match.groups("")
    entry = Report()
    if (value := counter(loss, line)) is not None:
        entry["packet_loss_dup"] = value
    if (value := counter(percent, line)) is not None:
        entry["packet_loss_dup_percent"] = value
    if (value := counter(ehsr, line)) is not None:
        entry["ehsr"] = value
    receivers = reports.setdefault(manager, {}).setdefault(sender, {})
    add(receivers, receiver, entry, line)


@register(OS.CISCO_IOSXE, "show ip mrm status")
class ShowIpMrmStatusParser(
    BaseParser[ShowIpMrmStatusResult, "ShowIpMrmStatusResultWithNulls"]
):
    """Parse show ip mrm status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpMrmStatusResult:
        """Pair each printed timestamp with its report."""
        lines = cli_lines(output)
        if lines[:2] != ["IP MRM status report cache:", "Timestamp"]:
            raise ValueError(f"Invalid MRM status headings: {lines[:2]}")
        rows = table_rows(
            lines[2:], "Manager Test Sender Test Receiver Pkt Loss/Dup (%) Ehsr"
        )
        reports: dict[str, Reports] = {}
        for header, body in blocks(rows, _TIMESTAMP):
            if not body:
                raise ValueError(f"Missing MRM report: {header[0]}")
            for line in body:
                _report(line, reports.setdefault(header[0], {}))
        return {"reports": reports}
