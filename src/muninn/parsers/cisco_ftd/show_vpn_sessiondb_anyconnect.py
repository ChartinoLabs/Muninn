"""Parse Cisco ASA and FTD client session records."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines
from muninn.parsers.cisco_asa._cli import cli_lines as asa_lines
from muninn.parsers.cisco_asa._vpn_sessiondb import (
    Algorithm,
    SessionIndex,
    session_fields,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_ftd.show_vpn_sessiondb_anyconnect import (
        ShowVpnSessiondbAnyconnectResultWithNulls,
    )

Protocol = Annotated[str, SchemaDoc("AnyConnect protocol name.")]


class Session(TypedDict):
    """One indexed AnyConnect session."""

    username: str
    assigned_ip: NotRequired[str]
    assigned_ipv6: NotRequired[str]
    nac_result: NotRequired[str]
    session_encryption: NotRequired[str]
    session_hashing: NotRequired[str]
    public_ip: NotRequired[str]
    protocols: NotRequired[list[str]]
    license: NotRequired[str]
    encryption: NotRequired[dict[Protocol, Algorithm]]
    hashing: NotRequired[dict[Protocol, Algorithm]]
    bytes_tx: NotRequired[int]
    bytes_rx: NotRequired[int]
    group_policy: NotRequired[str]
    tunnel_group: NotRequired[str]
    login_time: NotRequired[str]
    duration: NotRequired[str]
    inactivity: NotRequired[str]
    vlan_mapping: NotRequired[str]
    vlan: NotRequired[str]
    audit_session_id: NotRequired[str]
    security_group: NotRequired[str]
    tunnel_zone: NotRequired[int]


class ShowVpnSessiondbAnyconnectResult(TypedDict):
    """Session type and active sessions by index."""

    session_type: str
    sessions: dict[SessionIndex, Session]


_LABELS = {
    "Username": "username",
    "Assigned IP": "assigned_ip",
    "Assigned IPv6": "assigned_ipv6",
    "NAC Result": "nac_result",
    "Public IP": "public_ip",
    "License": "license",
    "Group Policy": "group_policy",
    "Tunnel Group": "tunnel_group",
    "Inactivity": "inactivity",
    "VLAN Mapping": "vlan_mapping",
    "VLAN": "vlan",
    "Audt Sess ID": "audit_session_id",
    "Security Grp": "security_group",
    "Tunnel Zone": "tunnel_zone",
}


def _session(lines: list[str]) -> tuple[str, Session]:
    index, fields = session_fields(lines, _LABELS)
    if "username" not in fields:
        raise ValueError(f"Missing username: {lines[0]}")
    # Keep FTD's per-protocol maps separate from legacy ASA session values.
    for key in ("encryption", "hashing"):
        if isinstance(fields.get(key), str):
            fields["session_" + key] = fields.pop(key)
    return index, cast(Session, fields)


@register(OS.CISCO_ASA, "show vpn-sessiondb webvpn")
@register(
    OS.CISCO_ASA,
    r"show vpn-sessiondb anyconnect (?P<sort>sort) inactivity",
    doc_template="show vpn-sessiondb anyconnect <sort> inactivity",
)
@register(OS.CISCO_ASA, "show vpn-sessiondb anyconnect")
@register(OS.CISCO_FTD, "show vpn-sessiondb anyconnect")
class ShowVpnSessiondbAnyconnectParser(
    BaseParser[
        ShowVpnSessiondbAnyconnectResult, "ShowVpnSessiondbAnyconnectResultWithNulls"
    ]
):
    """Read AnyConnect session details and per-protocol algorithms."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VPN, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVpnSessiondbAnyconnectResult:
        """Keep multiple sessions for the same username separate."""
        lines = cli_lines(output, "show vpn-sessiondb anyconnect")
        if lines and not lines[0].strip().startswith("Session Type:"):
            lines = asa_lines(output)
        if not lines or not (
            header := re.fullmatch(r"Session Type:\s+(.+)", lines[0].strip())
        ):
            raise ValueError(f"Missing VPN session header: {lines[:1]}")
        sessions: dict[str, Session] = {}
        starts = [
            i for i, line in enumerate(lines) if re.match(r"\s*Username\s*:", line)
        ]
        if not starts or starts[0] != 1:
            raise ValueError(f"Expected VPN session: {lines[1:2]}")
        for start, end in zip(starts, [*starts[1:], len(lines)], strict=True):
            index, entry = _session(lines[start:end])
            if index in sessions:
                raise ValueError(f"Duplicate session: {lines[start]}")
            sessions[index] = entry
        return ShowVpnSessiondbAnyconnectResult(
            session_type=header[1], sessions=sessions
        )
