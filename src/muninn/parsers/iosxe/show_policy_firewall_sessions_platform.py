"""Parse IOS-XE 'show policy-firewall sessions platform v6-source-address' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CELL, add
from ._security import IP_ADDRESS, NUMBER, PLACEHOLDER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_firewall_sessions_platform import (
        ShowPolicyFirewallSessionsPlatformResultWithNulls,
    )


SessionId = Annotated[str, SchemaDoc("Hexadecimal firewall session ID.")]


class SessionEntry(TypedDict):
    """Endpoints, protocol, and session flags in the QFP listing."""

    source_address: str
    source_port: NotRequired[int]
    destination_address: str
    destination_port: NotRequired[int]
    protocol: NotRequired[int | str]
    id_pair: Annotated[
        list[int], SchemaDoc("Unlabeled numeric pair after the protocol number.")
    ]
    application_id: NotRequired[str]
    application: NotRequired[str]
    flags: NotRequired[str]
    trailing_value: NotRequired[
        Annotated[int, SchemaDoc("Unlabeled number following the session flags.")]
    ]


class ShowPolicyFirewallSessionsPlatformResult(TypedDict):
    """Platform firewall sessions keyed by session ID."""

    sessions: dict[SessionId, SessionEntry]


_SESSION = re.compile(
    rf"Session ID:\s*(0x[\da-fA-F]+)\s+({IP_ADDRESS})\s+{NUMBER}"
    rf"\s+({IP_ADDRESS})\s+{NUMBER}"
    rf"\s+proto\s+({CELL})\s+\((\d+):(\d+)\)"
    rf"(?:\s+\((0x[\da-fA-F]+|{PLACEHOLDER}):([^)]*)\))?"
    rf"\s+\[([^\]]*)\](?:\s+{NUMBER})?"
)


def _session(row: re.Match[str]) -> SessionEntry:
    entry = SessionEntry(
        source_address=row[2],
        destination_address=row[4],
        id_pair=[int(row[7]), int(row[8])],
    )
    if row[3]:
        entry["source_port"] = int(row[3])
    if row[5]:
        entry["destination_port"] = int(row[5])
    if has_value(row[6]):
        entry["protocol"] = int(row[6]) if row[6].isdecimal() else row[6]
    if row[9] and has_value(row[9]):
        entry["application_id"] = row[9]
    if row[10] and has_value(row[10]):
        entry["application"] = row[10]
    if has_value(row[11]):
        entry["flags"] = row[11]
    if row[12]:
        entry["trailing_value"] = int(row[12])
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show policy-firewall sessions platform destination-port (?P<port>\d+)",
    doc_template="show policy-firewall sessions platform destination-port <port>",
)
@register(
    OS.CISCO_IOSXE,
    r"show policy-firewall sessions platform v6-source-address (?P<address>[^\s|]+)",
    doc_template="show policy-firewall sessions platform v6-source-address <address>",
)
class ShowPolicyFirewallSessionsPlatformParser(
    BaseParser[
        ShowPolicyFirewallSessionsPlatformResult,
        "ShowPolicyFirewallSessionsPlatformResultWithNulls",
    ]
):
    """Parse 'show policy-firewall sessions platform v6-source-address' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPolicyFirewallSessionsPlatformResult:
        """Read the session rows after the QFP command and flag legend."""
        lines = Lines(output, r"show policy-firewall sessions platform .+")
        lines.expect(
            r"--show platform hardware qfp active feature firewall datapath scb .+ --"
        )
        lines.expect(
            r"\[s=session\s+i=imprecise channel .+ A/D=appfw action allow/deny\]"
        )
        sessions: dict[str, SessionEntry] = {}
        while lines.rows:
            raw = lines.rows.popleft()
            row = _SESSION.fullmatch(raw)
            if not row and raw.startswith("Session ID:") and lines.rows:
                raw += " " + lines.rows.popleft()
                row = _SESSION.fullmatch(raw)
            if not row:
                raise ValueError(f"Invalid firewall session: {raw}")
            add(sessions, row[1], _session(row), raw)
        if not sessions:
            raise ValueError("Missing firewall session rows")
        return {"sessions": sessions}
