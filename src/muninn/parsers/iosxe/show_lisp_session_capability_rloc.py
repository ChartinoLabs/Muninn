"""Parse IOS-XE show lisp vrf <vrf> session capability <rloc> output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fields import (
    add,
    cli_lines,
    is_placeholder,
    named_blocks,
    read_fields,
)
from muninn.parsers.iosxe._security import IP_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

from ._lisp_reports import ENDPOINT, NAME, Endpoint

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_session_capability_rloc import (
        ShowLispSessionCapabilityRlocResultWithNulls,
    )


class Capabilities(TypedDict, total=False):
    """Capability bit mask and its decoded names."""

    flags: str
    capabilities: list[str]


class Exchange(TypedDict, total=False):
    """Local endpoint, exchange status, and capability counters."""

    local_address: str
    capability_exchange_complete: str
    capability_sent: Capabilities
    capability_received: Capabilities
    receive_count: int
    error_count: int


class ShowLispSessionCapabilityRlocResult(TypedDict):
    """Capability exchange by peer endpoint."""

    peers: dict[Endpoint, Exchange]


_LABELS = {
    "Local address": "local_address",
    "Capability Exchange Complete": "capability_exchange_complete",
    "Receive count": "receive_count",
    "Error count": "error_count",
}


def _exchange(rows: list[str]) -> Exchange:
    fields: dict[str, object] = {}
    active: Capabilities | None = None
    column = 0
    for raw in rows:
        line = raw.strip()
        if match := re.fullmatch(
            rf"Capability (Sent|Received):\s+(0x[\da-fA-F]+|{PLACEHOLDER})", line
        ):
            column = raw.index(match[2], raw.index(":") + 1)
            active = Capabilities()
            if not is_placeholder(match[2]):
                active["flags"] = match[2]
            add(fields, "capability_" + match[1].lower(), active, line)
        elif active is not None and len(raw) - len(line) == column and ":" not in line:
            if not is_placeholder(line):
                active.setdefault("capabilities", []).append(line)
        else:
            active = None
            for key, value in read_fields(
                [line], _LABELS, {"receive_count", "error_count"}, strict=True
            ).items():
                add(fields, key, value, line)
    if not fields:
        raise ValueError("Missing capability exchange details")
    return cast(Exchange, fields)


@register(
    OS.CISCO_IOSXE,
    rf"show lisp vrf (?P<vrf>{NAME}) session capability (?P<rloc>{IP_ADDRESS})",
    doc_template="show lisp vrf <vrf> session capability <rloc>",
)
class ShowLispSessionCapabilityRlocParser(
    BaseParser[
        ShowLispSessionCapabilityRlocResult,
        "ShowLispSessionCapabilityRlocResultWithNulls",
    ]
):
    """Parse show lisp vrf <vrf> session capability <rloc> output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispSessionCapabilityRlocResult:
        """Associate indented capability names with the sent or received mask."""
        lines = cli_lines(output, aligned=True)
        if not lines or lines[0].strip() != "Session Capability Exchange":
            raise ValueError("Missing LISP capability exchange heading")
        peers = named_blocks(
            lines[1:], re.compile(rf"Peer address:\s+({ENDPOINT})"), keep_spacing=True
        )
        return {"peers": {key: _exchange(rows) for key, rows in peers.items()}}
