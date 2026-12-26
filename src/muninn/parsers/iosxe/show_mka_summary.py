"""Parse IOS-XE show mka summary output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, Lines, has_value
from muninn.parsers.iosxe.show_mka_statistics import (
    ShowMkaStatisticsResult,
    parse_statistics,
)
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mka_summary import ShowMkaSummaryResultWithNulls


PortId = Annotated[str, SchemaDoc("Local MKA virtual port ID.")]


class Session(TypedDict, total=False):
    """One two-line MKA session row."""

    local_tx_sci: str
    policy_name: str
    inherited: str
    key_server: str
    peer_rx_sci: str
    macsec_peers: int
    status: str
    ckn: str


class ShowMkaSummaryResult(TypedDict):
    """Session totals and rows followed by global MKA statistics."""

    total_mka_sessions: NotRequired[int]
    secured_sessions: NotRequired[int]
    pending_sessions: NotRequired[int]
    sessions: dict[InterfaceName, dict[PortId, Session]]
    global_statistics: NotRequired[ShowMkaStatisticsResult]


_SCI = rf"{MAC_ADDRESS}/[a-fA-F0-9]+"
_TOP = (
    rf"(?:(?P<sci>{_SCI}|{PLACEHOLDER})\s+)?"
    r"(?P<policy>\*[^*]+\*|.+?)(?:\s+(?P<inherited>\S+))?(?:\s+(?P<server>\S+))?"
)
_BOTTOM = (
    rf"(\d+)(?:\s+({_SCI}|{PLACEHOLDER}))?(?:\s+{NUMBER}\s|\s{{2}})"
    rf"(?:\s*(\S.*?))??(?:\s+([0-9a-fA-F]+|{PLACEHOLDER}))?"
)


def _top(lines: Lines) -> tuple[str, dict[str, str]]:
    row = lines.expect(rf"({INTERFACE_NAME})(?:\s+(.+))?")
    # Long interface names can leave the remaining fields on the next line.
    text = row[2] or lines.expect(rf"(?:{_SCI}|{PLACEHOLDER})\s+.+")[0]
    top = re.fullmatch(_TOP, text)
    if not top or (not top["sci"] and row.start(2) == row.end(1) + 1):
        raise ValueError(f"Invalid MKA session: {row[0]}")
    policy, inherited, server = top["policy"], top["inherited"], top["server"]
    # Two flags after a gap can follow a blank policy. A gap after the
    # policy alone leaves just the key-server flag.
    if inherited and not server and top["sci"]:
        if top.start("policy") - top.end("sci") > 1 and not policy.startswith("*"):
            policy, inherited, server = "", policy, inherited
        elif top.start("inherited") - top.end("policy") > 1:
            inherited, server = "", inherited
    return canonical_interface_name(row[1], os=OS.CISCO_IOSXE), {
        "local_tx_sci": top["sci"],
        "policy_name": policy,
        "inherited": inherited,
        "key_server": server,
    }


def _sessions(lines: Lines) -> dict[str, dict[str, Session]]:
    lines.expect("=+")
    lines.expect(r"Interface\s+Local-TxSCI\s+Policy-Name\s+Inherited\s+Key-Server")
    lines.expect(r"Port-ID\s+Peer-RxSCI\s+MACsec-Peers\s+Status\s+CKN")
    lines.expect("=+")
    sessions: dict[str, dict[str, Session]] = {}
    while lines.rows and lines.next_line != "MKA Global Statistics":
        name, fields = _top(lines)
        bottom = lines.expect(_BOTTOM)
        fields.update(peer_rx_sci=bottom[2], status=bottom[4], ckn=bottom[5])
        entry = cast(Session, {k: v for k, v in fields.items() if v and has_value(v)})
        if bottom[3]:
            entry["macsec_peers"] = int(bottom[3])
        add(sessions.setdefault(name, {}), bottom[1], entry, bottom[0])
    return sessions


@register(OS.CISCO_IOSXE, "show mka summary")
class ShowMkaSummaryParser(
    BaseParser[ShowMkaSummaryResult, "ShowMkaSummaryResultWithNulls"]
):
    """Parse show mka summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MACSEC})

    @classmethod
    def parse(cls, output: str) -> ShowMkaSummaryResult:
        """Read show mka summary output."""
        lines = Lines(command_body(output, "show mka summary"))
        total = lines.number(r"Total MKA Sessions\.+\s*(.+)")
        secured = lines.number(r"Secured Sessions\.+\s*(.+)")
        pending = lines.number(r"Pending Sessions\.+\s*(.+)")
        result = ShowMkaSummaryResult(sessions=_sessions(lines))
        if total is not None:
            result["total_mka_sessions"] = total
        if secured is not None:
            result["secured_sessions"] = secured
        if pending is not None:
            result["pending_sessions"] = pending
        if total and not result["sessions"]:
            raise ValueError("Missing MKA session rows")
        if lines.rows:
            result["global_statistics"] = parse_statistics(lines.rows, strict=True)
        return result
