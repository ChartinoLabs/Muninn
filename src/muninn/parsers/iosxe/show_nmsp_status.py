"""Parse IOS-XE show nmsp status output."""

import re
from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

from ._fields import CELL, add, cli_lines, counter_value, is_placeholder, sparse_row

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nmsp_status import ShowNmspStatusResultWithNulls


class NmspServer(TypedDict, total=False):
    """DNA Spaces or CMX peer activity and traffic counters."""

    active: str
    tx_echo_resp: int
    rx_echo_req: int
    tx_data: int
    rx_data: int
    transport: str


class ShowNmspStatusResult(TypedDict):
    """NMSP status by server IP address."""

    servers: dict[NeighborAddress, NmspServer]


_HEADER = (
    "DNA Spaces/CMX IP Address Active Tx Echo Resp "
    "Rx Echo Req Tx Data Rx Data Transport"
)
_ROW = re.compile(r"(\S+)" + rf"\s+({CELL})" * 6)


def _server(match: re.Match[str]) -> NmspServer:
    try:
        ip_address(match[1])
    except ValueError as exc:
        raise ValueError(f"Invalid NMSP address: {match[0]}") from exc
    fields: dict[str, str | int] = {}
    for key, value in (("active", match[2]), ("transport", match[7])):
        if not is_placeholder(value):
            fields[key] = value
    for key, value in zip(
        ("tx_echo_resp", "rx_echo_req", "tx_data", "rx_data"),
        match.groups()[2:6],
        strict=True,
    ):
        if (count := counter_value(value, match[0])) is not None:
            fields[key] = count
    return cast(NmspServer, fields)


@register(OS.CISCO_IOSXE, "show nmsp status")
class ShowNmspStatusParser(
    BaseParser[ShowNmspStatusResult, "ShowNmspStatusResultWithNulls"]
):
    """Parse show nmsp status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.WIRELESS, ParserTag.CONNECTIVITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowNmspStatusResult:
        """Read the CLI output."""
        servers: dict[str, NmspServer] = {}
        # An uncompressed IPv6 address can fill the column or force a wrap.
        output = re.sub(
            r"(?im)^([a-f0-9:]{39})(?:[ \t]*\r?\n[ \t]+|(?=\S))",
            r"\1 ",
            output,
        )
        for line in cli_lines(output):
            if " ".join(line.split()) in {
                "NMSP Status",
                _HEADER,
            } or SEPARATOR_DASH_RE.fullmatch(line):
                continue
            # The IPv4 and IPv6 rows have different column padding.
            match = (
                _ROW.fullmatch(line)
                or _ROW.fullmatch(sparse_row(line, (33, 43, 58, 73, 85, 99)))
                or _ROW.fullmatch(sparse_row(line, (38, 48, 62, 76, 88, 100)))
            )
            if not match:
                raise ValueError(f"Invalid NMSP row: {line}")
            add(servers, match[1], _server(match), line)
        if not servers:
            raise ValueError("Missing NMSP servers")
        return {"servers": servers}
