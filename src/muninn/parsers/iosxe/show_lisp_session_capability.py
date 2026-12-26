"""Parse IOS-XE show lisp vrf <vrf> session capability output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import (
    add,
    cli_lines,
    sparse_row,
)
from muninn.registry import register
from muninn.tags import ParserTag

from ._lisp_reports import ENDPOINT, NAME, Endpoint, table_lines, values

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_session_capability import (
        ShowLispSessionCapabilityResultWithNulls,
    )


class Capability(TypedDict, total=False):
    """Flags and counts for a session."""

    tx_flags: str
    rx_flags: str
    rx_count: int
    err_count: int


class ShowLispSessionCapabilityResult(TypedDict):
    """Session capabilities by peer endpoint."""

    peers: dict[Endpoint, Capability]


_ROW = re.compile(
    rf"({ENDPOINT})\s+(?P<tx_flags>0x[\da-fA-F]+|{PLACEHOLDER})\s+"
    rf"(?P<rx_flags>0x[\da-fA-F]+|{PLACEHOLDER})\s+"
    rf"(?P<rx_count>{NUMBER})\s+(?P<err_count>{NUMBER})"
)


@register(
    OS.CISCO_IOSXE,
    rf"show lisp vrf (?P<vrf>{NAME}) session capability",
    doc_template="show lisp vrf <vrf> session capability",
)
class ShowLispSessionCapabilityParser(
    BaseParser[
        ShowLispSessionCapabilityResult, "ShowLispSessionCapabilityResultWithNulls"
    ]
):
    """Parse show lisp vrf <vrf> session capability output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispSessionCapabilityResult:
        """Keep endpoint ports and flag masks as printed."""
        rows = cli_lines(output)
        if (
            len(rows) < 2
            or " ".join(rows[0].split()) != "Peer Tx Flags Rx Flags Rx count Err count"
        ):
            raise ValueError("Missing LISP session capability table")
        peers: dict[str, Capability] = {}
        gaps = tuple(m.start() - 1 for m in re.finditer(r"Tx|Rx|Err", rows[0]))
        for line in table_lines(rows[1:], gaps[0] + 1):
            match = _ROW.fullmatch(line) or _ROW.fullmatch(sparse_row(line, gaps))
            if not match:
                raise ValueError(f"Invalid session capability: {line}")
            entry = cast(Capability, values(match, numbers=("rx_count", "err_count")))
            add(peers, match[1], entry, line)
        return {"peers": peers}
