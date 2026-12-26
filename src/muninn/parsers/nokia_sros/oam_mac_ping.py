"""Parse Nokia SR OS OAM MAC ping output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines
from muninn.registry import register
from muninn.schema import SequenceNumber
from muninn.tags import ParserTag

from ._router_table import after_headings, data_lines, match_row
from ._tables import add_entry, reported

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.oam_mac_ping import OamMacPingResultWithNulls


class MacPingReply(TypedDict):
    """MAC ping request size and reply details."""

    size: int
    node_id: str
    diagnostic: NotRequired[str]
    path: str
    rtt_ms: NotRequired[float]


class OamMacPingResult(TypedDict):
    """MAC ping replies by request sequence number."""

    replies: dict[SequenceNumber, MacPingReply]


@register(OS.NOKIA_SROS, "oam mac-ping")
class OamMacPingParser(BaseParser[OamMacPingResult, "OamMacPingResultWithNulls"]):
    """Read OAM MAC ping requests and replies."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.CONNECTIVITY, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> OamMacPingResult:
        """Pair each request with its matching reply."""
        lines = after_headings(
            data_lines("\n".join(cli_lines(output, cls.command))),
            ("Seq Node-id Path RTT",),
        )
        result = OamMacPingResult(replies={})
        for index in range(0, len(lines), 2):
            request = match_row(
                r"\[Send request Seq\. (\d+), Size (\d+)\]", lines[index]
            )
            if index + 1 == len(lines):
                raise ValueError(f"Missing MAC ping reply: {request[0]}")
            row = match_row(
                r"(\d+)\s+(\S+)\s+(?:(\S.*?)\s+)?(\S+)\s+(?:(\d+(?:\.\d+)?)ms|(?i:--?|n/a))",
                lines[index + 1],
            )
            if row[1] != request[1]:
                raise ValueError(f"Mismatched sequence: {row[0]}")
            reply = MacPingReply(
                size=int(request[2]),
                node_id=row[2],
                path=row[4],
            )
            if reported(row[3]):
                reply["diagnostic"] = row[3]
            if row[5]:
                reply["rtt_ms"] = float(row[5])
            add_entry(result["replies"], row[1], reply, row[0])
        if not result["replies"]:
            raise ValueError("Missing MAC ping replies")
        return result
