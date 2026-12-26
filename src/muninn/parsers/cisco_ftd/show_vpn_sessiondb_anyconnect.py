"""Parse Cisco FTD AnyConnect session records."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, populated
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_ftd.show_vpn_sessiondb_anyconnect import (
        ShowVpnSessiondbAnyconnectResultWithNulls,
    )

SessionIndex = Annotated[str, SchemaDoc("VPN session index.")]
Protocol = Annotated[str, SchemaDoc("AnyConnect protocol name.")]


class Algorithm(TypedDict):
    """Protocol count and algorithm, when present."""

    count: int
    algorithm: NotRequired[str]


class Session(TypedDict):
    """One indexed AnyConnect session."""

    username: str
    assigned_ip: NotRequired[str]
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
    "Index": "index",
    "Assigned IP": "assigned_ip",
    "Public IP": "public_ip",
    "Protocol": "protocols",
    "License": "license",
    "Encryption": "encryption",
    "Hashing": "hashing",
    "Bytes Tx": "bytes_tx",
    "Bytes Rx": "bytes_rx",
    "Group Policy": "group_policy",
    "Tunnel Group": "tunnel_group",
    "Login Time": "login_time",
    "Duration": "duration",
    "Inactivity": "inactivity",
    "VLAN Mapping": "vlan_mapping",
    "VLAN": "vlan",
    "Audt Sess ID": "audit_session_id",
    "Security Grp": "security_group",
    "Tunnel Zone": "tunnel_zone",
}


def _algorithms(value: str, line: str) -> dict[str, Algorithm]:
    result: dict[str, Algorithm] = {}
    for part in re.split(r"\s{2,}", value):
        match = re.fullmatch(r"(\S+):\s+\((\d+)\)(\S+)", part)
        if not match or match[1] in result:
            raise ValueError(f"Invalid protocol details: {line}")
        entry = Algorithm(count=int(match[2]))
        if populated(match[3]):
            entry["algorithm"] = match[3]
        result[match[1]] = entry
    return result


def _value(key: str, value: str, line: str) -> object:
    if key in {"bytes_tx", "bytes_rx", "tunnel_zone"}:
        if not value.isdecimal():
            raise ValueError(f"Invalid session counter: {line}")
        return int(value)
    if key in {"hashing", "encryption"}:
        return _algorithms(value, line)
    if key == "protocols":
        return value.split()
    return value


def _session(lines: list[str]) -> tuple[str, Session]:
    fields: dict[str, object] = {}
    seen = set()
    for line in lines:
        # A full first column can leave just one space before the second label.
        for cell in re.split(
            r"\s+(?=(?:Index|Public IP|Bytes Rx|Tunnel Group|VLAN|Tunnel Zone)\s+:)",
            line,
        ):
            label, sep, value = cell.partition(":")
            key = _LABELS.get(label.strip())
            if not sep or not key or key in seen:
                raise ValueError(f"Unexpected session field: {line}")
            seen.add(key)
            if populated(value.strip()):
                fields[key] = _value(key, value.strip(), line)
    index = str(fields.pop("index", ""))
    if not index.isdecimal() or "username" not in fields:
        raise ValueError(f"Missing username or session index: {lines[0]}")
    return index, cast(Session, fields)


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
        if len(lines) < 2 or not (
            header := re.fullmatch(r"Session Type:\s+(.+)", lines[0].strip())
        ):
            raise ValueError("Missing VPN session header or sessions")
        sessions: dict[str, Session] = {}
        starts = [
            i for i, line in enumerate(lines) if re.match(r"\s*Username\s*:", line)
        ]
        if not starts or starts[0] != 1:
            raise ValueError(f"Expected VPN session: {lines[1]}")
        for start, end in zip(starts, [*starts[1:], len(lines)], strict=True):
            index, entry = _session(lines[start:end])
            if index in sessions:
                raise ValueError(f"Duplicate session: {lines[start]}")
            sessions[index] = entry
        return ShowVpnSessiondbAnyconnectResult(
            session_type=header[1], sessions=sessions
        )
